package apis

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/filesystem"
	"github.com/pocketbase/pocketbase/tools/list"
	"github.com/pocketbase/pocketbase/tools/router"
	"github.com/pocketbase/pocketbase/tools/security"
	"github.com/spf13/cast"
	"golang.org/x/sync/semaphore"
	"golang.org/x/sync/singleflight"
)

var imageContentTypes = []string{"image/png", "image/jpg", "image/jpeg", "image/gif", "image/webp"}
var defaultThumbSizes = []string{"100x100"}

// bindFileApi registers the file api endpoints and the corresponding handlers.
func bindFileApi(app core.App, rg *router.RouterGroup[*core.RequestEvent]) {
	maxWorkers := cast.ToInt64(os.Getenv("PB_THUMBS_MAX_WORKERS"))
	if maxWorkers <= 0 {
		maxWorkers = int64(runtime.NumCPU() + 2) // the value is arbitrary chosen and may change in the future
	}

	maxWait := cast.ToInt64(os.Getenv("PB_THUMBS_MAX_WAIT"))
	if maxWait <= 0 {
		maxWait = 60
	}

	api := fileApi{
		thumbGenPending: new(singleflight.Group),
		thumbGenSem:     semaphore.NewWeighted(maxWorkers),
		thumbGenMaxWait: time.Duration(maxWait) * time.Second,
	}

	sub := rg.Group("/files")
	sub.POST("/token", api.fileToken).Bind(RequireAuth())
	sub.GET("/{collection}/{recordId}/{filename}", api.download).Bind(collectionPathRateLimit("", "file"))
}

type fileApi struct {
	// thumbGenSem is a semaphore to prevent too much concurrent
	// requests generating new thumbs at the same time.
	thumbGenSem *semaphore.Weighted

	// thumbGenPending represents a group of currently pending
	// thumb generation processes.
	thumbGenPending *singleflight.Group

	// thumbGenMaxWait is the maximum waiting time for starting a new
	// thumb generation process.
	thumbGenMaxWait time.Duration
}

func (api *fileApi) fileToken(e *core.RequestEvent) error {
	// extra check for just in case the handler is called in a different context
	if e.Auth == nil {
		return e.UnauthorizedError("Missing auth context.", nil)
	}

	data := struct {
		Files []string `json:"files" form:"files"`
	}{}
	if err := e.BindBody(&data); err != nil {
		return e.BadRequestError("An error occurred while loading the submitted data.", err)
	}

	// normalize and validate the explicitly requested files (if any)
	for i, file := range data.Files {
		normalized, err := normalizeFileTokenFileRef(e.App, file)
		if err != nil {
			return e.BadRequestError("Invalid file token files.", err)
		}
		data.Files[i] = normalized
	}

	token, err := e.Auth.NewFileToken(data.Files...)
	if err != nil {
		return e.InternalServerError("Failed to generate file token", err)
	}

	event := new(core.FileTokenRequestEvent)
	event.RequestEvent = e
	event.Token = token
	event.Record = e.Auth

	return e.App.OnFileTokenRequest().Trigger(event, func(e *core.FileTokenRequestEvent) error {
		return execAfterSuccessTx(true, e.App, func() error {
			return e.JSON(http.StatusOK, map[string]string{"token": e.Token})
		})
	})
}

func (api *fileApi) download(e *core.RequestEvent) error {
	collection, err := e.App.FindCachedCollectionByNameOrId(e.Request.PathValue("collection"))
	if err != nil {
		return e.NotFoundError("", nil)
	}

	recordId := e.Request.PathValue("recordId")
	if recordId == "" {
		return e.NotFoundError("", nil)
	}

	record, err := e.App.FindRecordById(collection, recordId)
	if err != nil {
		return e.NotFoundError("", err)
	}

	filename := e.Request.PathValue("filename")

	fileField := record.FindFileFieldByFile(filename)
	if fileField == nil {
		return e.NotFoundError("", nil)
	}

	// check whether the request is authorized to view the protected file
	if fileField.Protected {
		originalRequestInfo, err := e.RequestInfo()
		if err != nil {
			return e.InternalServerError("Failed to load request info", err)
		}

		token := e.Request.URL.Query().Get("token")
		authRecord, _ := e.App.FindAuthRecordByToken(token, core.TokenTypeFile)

		// reset the auth state if it is superuser and it is not whitelisted
		// (not critical because file tokens are short-lived but checked nonetheless as an extra precaution)
		if authRecord != nil && authRecord.IsSuperuser() {
			allowedIPs := e.App.Settings().SuperuserIPs
			if len(allowedIPs) > 0 && !isIPInList(allowedIPs, e.RealIP()) {
				authRecord = nil
			}
		}

		// create a shallow copy of the cached request data and adjust it to the current auth record (if any)
		requestInfo := *originalRequestInfo
		requestInfo.Context = core.RequestInfoContextProtectedFile
		requestInfo.Auth = authRecord

		if ok, _ := e.App.CanAccessRecord(record, &requestInfo, record.Collection().ViewRule); !ok {
			return e.NotFoundError("", errors.New("insufficient permissions to access the file resource"))
		}

		// if the file token has an explicit files manifest make sure that
		// the requested file is part of it
		// (tokens without a manifest are not bound to a particular file
		// and are allowed for backward compatibility)
		if authRecord != nil && !isFileAllowedByTokenManifest(token, collection, record, fileField, filename) {
			return e.NotFoundError("", errors.New("the file token is not authorized to access the requested file"))
		}
	}

	baseFilesPath := record.BaseFilesPath()

	// fetch the original view file field related record
	if collection.IsView() {
		fileRecord, err := e.App.FindRecordByViewFile(collection.Id, fileField.Name, filename)
		if err != nil {
			return e.NotFoundError("", fmt.Errorf("failed to fetch view file field record: %w", err))
		}
		baseFilesPath = fileRecord.BaseFilesPath()
	}

	fsys, err := e.App.NewFilesystem()
	if err != nil {
		return e.InternalServerError("Filesystem initialization failure.", err)
	}
	defer fsys.Close()

	originalPath := baseFilesPath + "/" + filename

	event := new(core.FileDownloadRequestEvent)
	event.RequestEvent = e
	event.Collection = collection
	event.Record = record
	event.FileField = fileField
	event.ServedPath = originalPath
	event.ServedName = filename

	// check for valid thumb size param
	thumbSize := e.Request.URL.Query().Get("thumb")
	if thumbSize != "" && (list.ExistInSlice(thumbSize, defaultThumbSizes) || list.ExistInSlice(thumbSize, fileField.Thumbs)) {
		// extract the original file meta attributes and check it existence
		oAttrs, oAttrsErr := fsys.Attributes(originalPath)
		if oAttrsErr != nil {
			return e.NotFoundError("", err)
		}

		// check if it is an image
		if list.ExistInSlice(oAttrs.ContentType, imageContentTypes) {
			// add thumb size as file suffix
			event.ServedName = thumbSize + "_" + filename
			event.ServedPath = baseFilesPath + "/thumbs_" + filename + "/" + event.ServedName

			// create a new thumb if it doesn't exist
			if exists, _ := fsys.Exists(event.ServedPath); !exists {
				if err := api.createThumb(e, fsys, originalPath, event.ServedPath, thumbSize); err != nil {
					e.App.Logger().Warn(
						"Fallback to original - failed to create thumb "+event.ServedName,
						slog.Any("error", err),
						slog.String("original", originalPath),
						slog.String("thumb", event.ServedPath),
					)

					// fallback to the original
					event.ThumbError = err
					event.ServedName = filename
					event.ServedPath = originalPath
				}
			}
		}
	}

	if thumbSize != "" && event.ThumbError == nil && event.ServedPath == originalPath {
		event.ThumbError = fmt.Errorf("the thumb size %q or the original file format are not supported", thumbSize)
	}

	// clickjacking shouldn't be a concern when serving uploaded files,
	// so it safe to unset the global X-Frame-Options to allow files embedding
	// (note: it is out of the hook to allow users to customize the behavior)
	e.Response.Header().Del("X-Frame-Options")

	return e.App.OnFileDownloadRequest().Trigger(event, func(e *core.FileDownloadRequestEvent) error {
		err = execAfterSuccessTx(true, e.App, func() error {
			return fsys.Serve(e.Response, e.Request, e.ServedPath, e.ServedName)
		})
		if err != nil {
			return e.NotFoundError("", err)
		}

		return nil
	})
}

func (api *fileApi) createThumb(
	e *core.RequestEvent,
	fsys *filesystem.System,
	originalPath string,
	thumbPath string,
	thumbSize string,
) error {
	ch := api.thumbGenPending.DoChan(thumbPath, func() (any, error) {
		ctx, cancel := context.WithTimeout(e.Request.Context(), api.thumbGenMaxWait)
		defer cancel()

		if err := api.thumbGenSem.Acquire(ctx, 1); err != nil {
			return nil, err
		}
		defer api.thumbGenSem.Release(1)

		return nil, fsys.CreateThumb(originalPath, thumbPath, thumbSize)
	})

	res := <-ch

	api.thumbGenPending.Forget(thumbPath)

	return res.Err
}

// normalizeFileTokenFileRef validates the provided "collection/recordId/fieldName/filename"
// file reference and returns its canonical form with the collection and record
// identifiers resolved to their ids.
func normalizeFileTokenFileRef(app core.App, ref string) (string, error) {
	parts := strings.SplitN(ref, "/", 4)
	if len(parts) != 4 || parts[0] == "" || parts[1] == "" || parts[2] == "" || parts[3] == "" {
		return "", fmt.Errorf("invalid file reference %q (expects collection/recordId/fieldName/filename)", ref)
	}

	collection, err := app.FindCachedCollectionByNameOrId(parts[0])
	if err != nil {
		return "", fmt.Errorf("invalid file reference %q - failed to fetch collection: %w", ref, err)
	}

	fileField, ok := collection.Fields.GetByName(parts[2]).(*core.FileField)
	if !ok {
		return "", fmt.Errorf("invalid file reference %q - missing or non-file field %q", ref, parts[2])
	}

	record, err := app.FindRecordById(collection, parts[1])
	if err != nil {
		return "", fmt.Errorf("invalid file reference %q - failed to fetch record: %w", ref, err)
	}

	if filename := parts[3]; !slices.Contains(record.GetStringSlice(fileField.Name), filename) {
		return "", fmt.Errorf("invalid file reference %q - the record doesn't have file %q", ref, filename)
	}

	return collection.Id + "/" + record.Id + "/" + fileField.Name + "/" + parts[3], nil
}

// isFileAllowedByTokenManifest checks whether the requested file is part of
// the explicit files manifest of the provided file token.
//
// Tokens without a files manifest (aka. legacy tokens generated before the
// manifest support) are allowed to access any file for backward compatibility.
func isFileAllowedByTokenManifest(token string, collection *core.Collection, record *core.Record, fileField *core.FileField, filename string) bool {
	// the token is already verified at this point so it is safe to parse it unverified
	claims, err := security.ParseUnverifiedJWT(token)
	if err != nil {
		return false
	}

	files := cast.ToStringSlice(claims[core.TokenClaimFiles])
	if len(files) == 0 {
		return true // no manifest - legacy token
	}

	ref := collection.Id + "/" + record.Id + "/" + fileField.Name + "/" + filename

	return slices.Contains(files, ref)
}
