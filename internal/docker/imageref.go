package docker

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ContainerInspector is the call ResolveImageRef needs beyond the list; the
// production *Client implements it.
type ContainerInspector interface {
	InspectContainer(ctx context.Context, id string) (*ContainerInspect, error)
}

var _ ContainerInspector = (*Client)(nil)

var hexID = regexp.MustCompile(`^[0-9a-f]{12,64}$`)

// IsBareImageID reports whether image is not a reference but the ID of the
// image imageID: "sha256:<64 hex>", or that hex (shortened to no less than
// the 12 digits the docker CLI prints) without the prefix.
func IsBareImageID(image, imageID string) bool {
	id := strings.TrimPrefix(image, "sha256:")
	if !hexID.MatchString(id) {
		return false
	}
	return len(id) == 64 || strings.HasPrefix(strings.TrimPrefix(imageID, "sha256:"), id)
}

// ResolveImageRef returns c with Image set to the reference the container was
// created from. The Engine lists a container by bare image ID once its tag
// points at a newer image (someone pulled the tag and did not recreate the
// container); the reference is then only in the container's own config. When
// the container was itself created from an ID, that ID is all there is and c
// comes back unchanged with a nil error.
//
// lister is the client c came from. An error means the reference could not be
// read, so nothing can be said about c's updates.
func ResolveImageRef(ctx context.Context, lister any, c Container) (Container, error) {
	if !IsBareImageID(c.Image, c.ImageID) {
		return c, nil
	}
	ci, ok := lister.(ContainerInspector)
	if !ok {
		return c, errors.New("docker: container is listed by image ID and its configured reference cannot be read")
	}
	insp, err := ci.InspectContainer(ctx, c.ID)
	if err != nil {
		return c, fmt.Errorf("container is listed by image ID and could not be inspected: %w", err)
	}
	if insp == nil {
		return c, errors.New("docker: container is listed by image ID and no longer exists")
	}
	if insp.ImageRef != "" {
		c.Image = insp.ImageRef
	}
	return c, nil
}
