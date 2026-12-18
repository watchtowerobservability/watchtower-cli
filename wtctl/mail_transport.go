package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
)

const mailTransportUsage = `usage: wtctl mail-transport set --from <verified sender address> [--org <org_...>]   (keeps the stored key; WT-H13)`

// mailTransportMain is `wtctl mail-transport set --from <addr>`: PUT /v1/orgs/{org}/mail-transport
// with only from_email, so the stored Hermeticor key, url and from_domain are kept.
func mailTransportMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "set" {
		return errors.New(mailTransportUsage)
	}
	fs := flag.NewFlagSet("mail-transport set", flag.ContinueOnError)
	api := fs.String("api", apiEnv(), "API base URL; default $WT_API_URL")
	key := fs.String("key", os.Getenv("WT_API_KEY"), "API key; default $WT_API_KEY")
	org := fs.String("org", os.Getenv("WT_ORG"), "org id; default $WT_ORG")
	from := fs.String("from", "", "a verified Hermeticor sender address; all org mail is sent from it")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *api == "" || *key == "" || *org == "" || !strings.Contains(*from, "@") {
		return errors.New(mailTransportUsage + "\n  needs --api, --key, --org (or $WT_API_URL, $WT_API_KEY, $WT_ORG) and --from")
	}
	u := strings.TrimRight(*api, "/") + "/v1/orgs/" + url.PathEscape(*org) + "/mail-transport"
	var t struct {
		FromEmail *string `json:"from_email"`
		Verified  bool    `json:"verified"`
		Reason    *string `json:"reason"`
	}
	if err := call(ctx, "PUT", u, *key, map[string]string{"from_email": *from}, &t); err != nil {
		return err
	}
	fmt.Fprintf(out, "from_email set to %s (verified: %t)\n", *from, t.Verified)
	if t.Reason != nil && *t.Reason != "" {
		fmt.Fprintln(out, "reason:", *t.Reason)
	}
	return nil
}
