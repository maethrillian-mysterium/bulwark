package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// ErrImageNotFound is returned by RemoveImage when the daemon has no such
// image (404): it is already gone.
var ErrImageNotFound = errors.New("docker: image not found")

// ErrImageConflict is returned by RemoveImage when the daemon refuses the
// removal (409): the image is used by a container, or is referenced in more
// than one repository (removal by ID is refused then; several tags in ONE
// repository are only untagged and the image is deleted). bulwark never
// forces it.
var ErrImageConflict = errors.New("docker: image is in use or referenced by several repositories")

// ErrImageNotDeleted is returned by RemoveImage when the daemon answered 200
// but deleted nothing: the response lists only Untagged entries, so the image
// is still there.
var ErrImageNotDeleted = errors.New("docker: image was only untagged, not deleted")

// RemoveImage deletes the image with the given ID. It never forces: the
// daemon refuses an image a container uses or that is referenced in more than
// one repository, so a mistaken call cannot take down a running service. noprune=true: untagged
// parent images are never removed with it.
func (c *Client) RemoveImage(ctx context.Context, id string) error {
	if id == "" {
		return errors.New("docker: RemoveImage requires an id")
	}
	ctx, cancel := context.WithTimeout(ctx, c.writeTimeout())
	defer cancel()
	path := "/images/" + pathEscapeID(id) + "?force=false&noprune=true"
	resp, err := c.do(ctx, "DELETE", path, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		var entries []struct{ Untagged, Deleted string }
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&entries); err != nil {
			return fmt.Errorf("%w: %s: unreadable response: %v", ErrImageNotDeleted, id, err)
		}
		for _, e := range entries {
			if e.Deleted != "" {
				return nil
			}
		}
		return fmt.Errorf("%w: %s", ErrImageNotDeleted, id)
	case http.StatusNotFound:
		return fmt.Errorf("%w: %s", ErrImageNotFound, id)
	case http.StatusConflict:
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("%w: %s: %s", ErrImageConflict, id, strings.TrimSpace(string(body)))
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	return fmt.Errorf("docker: DELETE /images/%s: %s — %s", id, resp.Status, strings.TrimSpace(string(body)))
}

// pathEscapeID escapes an image ID for a URL path segment. IDs look like
// "sha256:<hex>"; the colon is legal in a path segment.
func pathEscapeID(id string) string { return url.PathEscape(id) }
