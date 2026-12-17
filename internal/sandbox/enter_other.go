//go:build !linux

package sandbox

func enter(confinement) error {
	return ErrUnsupported
}
