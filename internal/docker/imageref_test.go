package docker

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const testImageHex = "95f45f955052d6485b34fb167a1b938e3dd684b4fc43115a77faf23593d4c513"

type stubInspector struct {
	insp  *ContainerInspect
	err   error
	calls int
}

func (s *stubInspector) InspectContainer(context.Context, string) (*ContainerInspect, error) {
	s.calls++
	return s.insp, s.err
}

func TestIsBareImageID(t *testing.T) {
	id := "sha256:" + testImageHex
	for image, want := range map[string]bool{
		id: true, testImageHex: true, testImageHex[:12]: true, "sha256:" + testImageHex[:12]: true,
		"sha256:" + strings.Repeat("a", 64): true,  // an ID, even if not this container's image
		strings.Repeat("a", 12):             false, // a repository that merely looks like hex
		testImageHex[:4]:                    true, testImageHex[:3]: false, "cafe": false,
		"busybox": false, "busybox@" + id: false, "python:3.12-alpine": false, "": false,
	} {
		if got := IsBareImageID(image, id); got != want {
			t.Errorf("IsBareImageID(%q) = %v, want %v", image, got, want)
		}
	}
}

func TestResolveImageRef(t *testing.T) {
	id := "sha256:" + testImageHex
	bare := Container{ID: "c1", Image: id, ImageID: id}
	ctx := context.Background()

	s := &stubInspector{insp: &ContainerInspect{ImageRef: "python:3.12-alpine"}}
	if got, err := ResolveImageRef(ctx, s, bare); err != nil || got.Image != "python:3.12-alpine" {
		t.Errorf("moved tag: image=%q err=%v", got.Image, err)
	}
	s = &stubInspector{insp: &ContainerInspect{ImageRef: "wrong"}}
	if got, err := ResolveImageRef(ctx, s, Container{Image: "nginx:1", ImageID: id}); err != nil || got.Image != "nginx:1" || s.calls != 0 {
		t.Errorf("an ordinary reference needs no inspect: image=%q err=%v calls=%d", got.Image, err, s.calls)
	}
	s = &stubInspector{insp: &ContainerInspect{ImageRef: id}}
	if got, err := ResolveImageRef(ctx, s, bare); err != nil || got.Image != id {
		t.Errorf("created from an ID: image=%q err=%v", got.Image, err)
	}
	for name, lister := range map[string]any{
		"inspect fails":  &stubInspector{err: errors.New("403")},
		"container gone": &stubInspector{},
		"cannot inspect": struct{}{},
	} {
		if got, err := ResolveImageRef(ctx, lister, bare); err == nil || got.Image != id {
			t.Errorf("%s: image=%q err=%v, want an error", name, got.Image, err)
		}
	}
}
