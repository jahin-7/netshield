package api

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/jahin-7/netshield/internal/qos"
)

func decodeQoS(data []byte) (*qos.Config, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var q qos.Config
	if err := dec.Decode(&q); err != nil {
		return nil, fmt.Errorf("decode qos config: %w", err)
	}
	return &q, nil
}
