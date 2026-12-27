//go:build !linux

package dnshist

import (
	"context"
	"fmt"
)

// Capture is unavailable off Linux.
type Capture struct{}

// StartCapture returns an error on platforms without AF_PACKET.
func StartCapture(ctx context.Context, db *DB) (*Capture, error) {
	return nil, fmt.Errorf("dnshist: capture requires linux")
}

// Run is a no-op off Linux.
func (c *Capture) Run(ctx context.Context) error {
	return fmt.Errorf("dnshist: capture requires linux")
}
