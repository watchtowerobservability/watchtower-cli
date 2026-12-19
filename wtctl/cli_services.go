package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
)

const servicesUsage = `usage: wtctl services settings <svc> [--reports always|on_problem_only]   (show, or set; on_problem_only = silent by design, no "stopped reporting" alert)`

// servicesMain is `wtctl services settings`: GET or PATCH /services/{svc}/settings.
func servicesMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "settings" {
		return errors.New(servicesUsage)
	}
	var o apiOpts
	fs := newAPIFlags("services settings", &o)
	reports := fs.String("reports", "", "set reports: always or on_problem_only")
	pos, err := parseInterleaved(fs, args[1:])
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New(servicesUsage)
	}
	base, err := o.base()
	if err != nil {
		return err
	}
	u := base + "/services/" + url.PathEscape(pos[0]) + "/settings"
	var res struct {
		Service string `json:"service"`
		Reports string `json:"reports"`
	}
	switch *reports {
	case "":
		err = call(ctx, "GET", u, o.key, nil, &res)
	case "always", "on_problem_only":
		err = call(ctx, "PATCH", u, o.key, map[string]string{"reports": *reports}, &res)
	default:
		return errors.New("--reports must be always or on_problem_only")
	}
	if err != nil {
		return err
	}
	if o.json {
		return emitOne(out, res)
	}
	_, err = fmt.Fprintf(out, "%s\treports=%s\n", res.Service, res.Reports)
	return err
}
