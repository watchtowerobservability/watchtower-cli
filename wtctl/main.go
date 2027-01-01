// Command wtctl is the Watchtower operator CLI.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/watchtowerobservability/watchtower-cli/internal/genreplay"
)

func main() {
	tokenFromEnv()
	args, err := applyContext(os.Args[1:]) // --context / $WT_CONTEXT / current context (contexts.go)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	tokenFromFile()
	os.Args = append(os.Args[:1], normalizeProjectArgs(args)...) // --project org/slug works wherever an id does
	if len(os.Args) >= 3 && os.Args[1] == "release" && os.Args[2] == "gate" {
		// --wait can outlast the 60 s of the other release commands; the flag bounds it.
		code, err := gateMain(context.Background(), os.Args[3:], os.Stdout)
		if helpExit(err, os.Args[3:]) {
			return
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "release gate failed:", err)
		}
		os.Exit(code)
	}
	if len(os.Args) >= 2 && os.Args[1] == "release" {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if err := releaseMain(ctx, os.Args[2:], os.Stdout); err != nil && !helpExit(err, os.Args[2:]) {
			fmt.Fprintln(os.Stderr, "release failed:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "lsp" {
		if err := lspMain(context.Background()); err != nil {
			fmt.Fprintln(os.Stderr, "lsp failed:", err)
			os.Exit(1)
		}
		return
	}
	for name, run := range map[string]func(context.Context, []string, io.Writer) error{
		"sourcemaps":     sourcemapsMain,
		"debug-files":    debugFilesMain,
		"symbols":        symbolsMain,
		"profile":        profileMain,
		"size":           sizeMain,
		"checks":         checksMain,
		"scan":           scanMain,
		"deps":           depsMain,
		"test":           testMain,
		"ci":             ciMain,
		"rules":          rulesMain,
		"routing":        routingMain,
		"security":       securityMain,
		"gatus":          gatusMain,
		"gen":            func(ctx context.Context, a []string, o io.Writer) error { return genreplay.Main(ctx, a, o, nil) },
		"apply":          applyMain,
		"plan":           planMain,
		"deploy":         deployMain,
		"init":           initMain,
		"import":         importMain,
		"migrate":        migrateMain,
		"shadow":         shadowMain,
		"diff":           diffMain,
		"export":         exportMain,
		"fmt":            fmtMain,
		"validate":       validateMain,
		"secrets":        secretsMain,
		"history":        historyMain,
		"rollback":       rollbackMain,
		"schema":         schemaMain,
		"completion":     completionMain,
		"datasets":       datasetsMain,
		"mcp":            mcpMain,
		"instrument":     instrumentMain,
		"dashboards":     dashboardsMain,
		"pipeline":       pipelineMain,
		"kafka":          kafkaMain,
		"backup":         backupMain,
		"archive":        archiveMain,
		"restore":        restoreMain,
		"fleet":          fleetMain,
		"upgrade":        upgradeMain,
		"license":        licenseMain,
		"admin":          adminMain,
		"org":            orgMain,
		"project":        projectMain,
		"loadtest":       loadtestMain,
		"evals":          evalsMain,
		"prompts":        promptsMain,
		"manifest":       manifestMain,
		"monitors":       monitorsMain,
		"services":       servicesMain,
		"how":            howMain,
		"mail-transport": mailTransportMain,
		"self-monitor":   selfMonitorMain,
		"internal":       internalMain,
		"bundle":         bundleMain,
		"agent":          agentMain,
		"k8s":            k8sMain,
		"activity":       activityMain,
		"metrics":        metricsMain,
		"plugin":         pluginMain,
		"integration":    integrationMain,
		"ch":             chMain,
		"mib":            mibMain,
		"login":          loginMain,
		"logout":         logoutMain,
		"provision":      provisionMain,
		"context":        contextMain,
		"query":          queryMain,
		"logs":           logsMain,
		"spans":          spansMain,
		"self-update":    selfUpdateMain,
		"tests":          testsMain,
		"doctor":         doctorMain,
		"health":         healthMain,
		"whoami":         whoamiMain,
		"config":         configMain,
		"issues":         issuesMain,
		"conditions":     conditionsMain,
		"alerts":         alertsMain,
		"readiness":      readinessMain,
		"agents":         agentsMain,
		"hosts":          hostsMain,
		"receivers":      receiversMain,
		"action":         actionMain,
		"oncall":         oncallMain,
		"checkins":       checkinsMain,
		"keys":           keysMain,
		"erase":          eraseMain,
		"dev":            devMain,
		"status":         statusMain,
		"env":            envMain,
		"version":        versionMain,
		"--version":      versionMain,
	} {
		if len(os.Args) >= 2 && os.Args[1] == name {
			limit := 30 * time.Minute
			if name == "gen" || name == "mcp" || name == "logs" || name == "dev" {
				limit = 24 * time.Hour // --duration governs
			}
			if name == "tests" {
				limit = 6 * time.Hour // `tests coverage go` runs every package's tests
			}
			ctx, cancel := context.WithTimeout(context.Background(), limit)
			defer cancel()
			if err := run(ctx, os.Args[2:], os.Stdout); err != nil && !helpExit(err, os.Args[2:]) {
				var ec exitCode
				if errors.As(err, &ec) {
					os.Exit(int(ec)) // `checks run` reports its own exit code (0, 1 or 2)
				}
				fmt.Fprintln(os.Stderr, name+" failed:", err)
				os.Exit(1)
			}
			return
		}
	}
	if len(os.Args) < 2 || os.Args[1] != "send-test" {
		printUsage(os.Stderr)
		os.Exit(2)
	}
	fs := newFlagSet("send-test", flag.ExitOnError)
	endpoint := fs.String("endpoint", "", "OTLP endpoint, e.g. http://localhost:4318")
	key := fs.String("key", "", "ingestion key (wti_...)")
	proto := fs.String("protocol", "http", "grpc or http")
	_ = fs.Parse(os.Args[2:])
	if *endpoint == "" || *key == "" {
		fs.Usage()
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := sendTest(ctx, *endpoint, *key, *proto, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "send-test failed:", err)
		os.Exit(1)
	}
}

// helpExit reports whether a command failed only because -h/--help was asked for: the flag
// package has printed the usage, so the exit is 0, not a failure.
func helpExit(err error, args []string) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, flag.ErrHelp) {
		return true
	}
	for _, a := range args {
		switch a {
		case "--":
			return false
		case "-h", "--h", "-help", "--help":
			return true
		}
	}
	return false
}

// printUsage writes the top-level `wtctl` usage, one line per command.
func printUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: wtctl send-test --endpoint <url> --key <wti_...> [--protocol grpc|http]")
	fmt.Fprintln(w, "       wtctl sourcemaps upload <dir> --api <url> --key <key> --project <id> [--release <version>]")
	fmt.Fprintln(w, "       wtctl debug-files upload <path>... --api <url> --key <key> --project <id> [--release <version>]")
	fmt.Fprintln(w, "       "+symbolsUsage[len("usage: "):])
	fmt.Fprintln(w, "       "+profileUsage[len("usage: "):])
	fmt.Fprintln(w, "       wtctl checks run--api <url> --key <key> --project <id> [--tag ci] [--wait] [--timeout 5m] [--junit out.xml]")
	fmt.Fprintln(w, "       "+ciUsage[len("usage: "):])
	fmt.Fprintln(w, "       "+ciJunitUsage[len("usage: "):])
	fmt.Fprintln(w, "       "+ciPlanUsage[len("usage: "):])
	fmt.Fprintln(w, "       wtctl checks import-playwright <file.spec.ts>")
	fmt.Fprintln(w, "       wtctl checks record-mobile --device <preset>|list [--app <build>] [--appium <url>]")
	fmt.Fprintln(w, "       wtctl checks import-postman <collection.json>")
	fmt.Fprintln(w, "       wtctl checks import-curl '<curl command>' | <file> | -")
	fmt.Fprintln(w, "       "+checksWatchUsage[len("usage: "):])
	fmt.Fprintln(w, "       wtctl rules import <rules.yaml> --api <url> --key <key> --project <id>")
	fmt.Fprintln(w, "       wtctl routing import-alertmanager <alertmanager.yaml> --api <url> --key <key> --project <id> [--apply]")
	fmt.Fprintln(w, "       wtctl deploy --sha <sha> --services <a,b>   (alias: wtctl deploy mark; one deployment per service)")
	fmt.Fprintln(w, "       "+deployUsage[len("usage: "):])
	fmt.Fprintln(w, "       wtctl release create <version> --api <url> --key <key> --project <id> [--commits auto|<range>] [--deploy <env>]")
	fmt.Fprintln(w, "       wtctl release gate <version> --api <url> --key <key> --project <id> [--wait] [--timeout 30m]   (exit 0 pass, 1 fail, 2 timeout or insufficient data)")
	fmt.Fprintln(w, "       "+genreplay.GenUsage[len("usage: "):])
	fmt.Fprintln(w, "       "+strings.ReplaceAll(asCodeUsage[len("usage: "):], "\n       ", "\n       "))
	fmt.Fprintln(w, "       "+importUsage[len("usage: "):])
	fmt.Fprintln(w, "       "+migrateUsage[len("usage: "):])
	fmt.Fprintln(w, "       "+shadowUsage[len("usage: "):])
	fmt.Fprintln(w, "       "+completionUsage[len("usage: "):])
	fmt.Fprintln(w, "       wtctl doctor [--json] [--runtime] [--prune] [--api <url>] [--key <key>] [--project <id>] | health [--json] [--fail-on error|warning|never] | whoami [--json]")
	fmt.Fprintln(w, "       wtctl config set log-level <glob> <level> --for 30m [--service s] | get | ls | unset <id>   (temporary SDK overrides)")
	fmt.Fprintln(w, "       "+strings.ReplaceAll(opsUsage[len("usage: "):], "\n       ", "\n       "))
	fmt.Fprintln(w, "       "+strings.ReplaceAll(keysUsage[len("usage: "):], "\n       ", "\n       "))
	fmt.Fprintln(w, "       "+parityUsage[len("usage: "):])
	fmt.Fprintln(w, "       wtctl dev [--addr 127.0.0.1:4318] [--signals logs,traces,metrics] [--json]   (local OTLP/HTTP sink, readable stream)")
	fmt.Fprintln(w, "       (the binary also answers to `wt`; the token comes from --key, $WT_TOKEN, $WT_API_KEY, wtctl login or ~/.config/watchtower/token)")
	fmt.Fprintln(w, "       "+strings.ReplaceAll(datasetsUsage[len("usage: "):], "\n       ", "\n       "))
	fmt.Fprintln(w, "       "+strings.ReplaceAll(evalsUsage[len("usage: "):], "\n", "\n       "))
	fmt.Fprintln(w, "       "+promptsUsage[len("usage: "):])
	fmt.Fprintln(w, "       "+strings.ReplaceAll(mcpUsage[len("usage: "):], "\n       ", "\n       "))
	fmt.Fprintln(w, "       "+strings.ReplaceAll(instrumentUsage[len("usage: "):], "\n       ", "\n       "))
	fmt.Fprintln(w, "       "+strings.ReplaceAll(dashboardsUsage[len("usage: "):], "\n       ", "\n       "))
	fmt.Fprintln(w, "       "+strings.ReplaceAll(monitorsUsage[len("usage: "):], "\n       ", "\n       "))
	fmt.Fprintln(w, "       "+servicesUsage[len("usage: "):])
	fmt.Fprintln(w, "       "+mailTransportUsage[len("usage: "):])
	fmt.Fprintln(w, "       "+kafkaUsage[len("usage: "):])
	fmt.Fprintln(w, "       "+backupUsage[len("usage: "):])
	fmt.Fprintln(w, "       "+archiveUsage[len("usage: "):])
	fmt.Fprintln(w, "       "+strings.ReplaceAll(pluginUsage[len("usage: "):], "\n       ", "\n       "))
	fmt.Fprintln(w, "       "+restoreUsage[len("usage: "):])
	fmt.Fprintln(w, "       "+chTuneUsage[len("usage: "):])
	fmt.Fprintln(w, "       "+strings.ReplaceAll(queryUsage[len("usage: "):], "\n       ", "\n       "))
	fmt.Fprintln(w, "       "+strings.ReplaceAll(contextUsage[len("usage: "):], "\n       ", "\n       "))
	fmt.Fprintln(w, "       "+strings.ReplaceAll(spansUsage[len("usage: "):], "\n       ", "\n       "))
	fmt.Fprintln(w, "       "+selfUpdateUsage[len("usage: "):])
	fmt.Fprintln(w, "       "+strings.ReplaceAll(testsUsage[len("usage: "):], "\n       ", "\n       "))
	fmt.Fprintln(w, "       "+versionUsage[len("usage: "):])
	fmt.Fprintln(w, "       "+provisionUsage[len("usage: "):])
	fmt.Fprintln(w, "       wtctl gatus config --api <url> --key <key> --project <slug> --project-id <prj_...> [--env <e>]")
	fmt.Fprintln(w, exitCodesHelp)
}

// exitCodesHelp documents the exit codes per command (F18).
const exitCodesHelp = `exit codes: 0 success; 1 failure (an error, a failed check or test, a missing secret)
  plan|diff --detailed-exitcode: 2 changes planned       release gate: 1 fail, 2 timeout or insufficient data
  doctor|health: 1 a check failed (health --fail-on)     readiness: 1 not ready
  secrets list: 1 a secretRef is not set                 validate|fmt --check: 1 invalid or unformatted
  checks run|ci gate: 1 a check failed                   bad flag: 1 (usage printed); unknown command: 2; -h: 0`
