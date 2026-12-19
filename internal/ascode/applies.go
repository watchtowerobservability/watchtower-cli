package ascode

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// NewApplyID is a fresh id for one apply run (X-WT-Apply-Id).
func NewApplyID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return "apl_" + hex.EncodeToString(b)
}

// Applies lists the project's recorded applies, newest first (GET /applies).
func (c *Client) Applies(ctx context.Context, limit int) ([]map[string]any, error) {
	var page struct {
		Data []map[string]any `json:"data"`
	}
	err := c.do(ctx, http.MethodGet, fmt.Sprintf("applies?limit=%d", limit), nil, &page)
	return page.Data, err
}

// RollbackApply undoes one apply on the server and summarizes the result per object.
func (c *Client) RollbackApply(ctx context.Context, id string) (string, error) {
	var out map[string]any
	if err := c.do(ctx, http.MethodPost, "applies/"+url.PathEscape(id)+"/rollback", map[string]any{}, &out); err != nil {
		return "", err
	}
	objs, _ := out["objects"].([]any)
	var bad []string
	for _, o := range objs {
		if m, ok := o.(map[string]any); ok && m["ok"] == false {
			bad = append(bad, fmt.Sprintf("%v/%v: %v", m["kind"], m["id"], m["status"]))
		}
	}
	msg := fmt.Sprintf("rolled back apply %s (%d object(s))", id, len(objs))
	if out["ok"] == false {
		return msg, fmt.Errorf("rollback of %s incomplete: %s", id, strings.Join(bad, "; "))
	}
	return msg, nil
}
