package cli

import (
	"context"
	"fmt"
	"io"
	"net"
	"slices"
	"time"

	"github.com/zoolcoder/mailctl/internal/cfapi"
	"github.com/zoolcoder/mailctl/internal/config"
	"github.com/zoolcoder/mailctl/internal/mail/purelymail"
	"github.com/zoolcoder/toolshell/doctor"
)

// The network checks are reached through these so tests stay offline.
var (
	verifyCloudflare = func(ctx context.Context, cfg config.Config, token string) error {
		return cfapi.New(cfg.Cloudflare.BaseURL, token).Do(ctx, "GET", "/user/tokens/verify", nil, nil)
	}
	verifyPurelymail = func(ctx context.Context, cfg config.Config, token string) error {
		_, err := purelymail.NewClient(cfg.Purelymail.BaseURL, token).CheckAccountCredit(ctx)
		return err
	}
	lookupNS = func(ctx context.Context, zone string) error {
		_, err := net.DefaultResolver.LookupNS(ctx, zone)
		return err
	}
)

// runDoctor checks everything mailctl needs before it can plan: the binary,
// the config, each credential and where it came from, and the provider APIs.
// It reads only; no check changes provider state.
func runDoctor(cfgPath, cfgSource string, asJSON bool, stdout io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	report := doctor.New(buildVersion())
	add := report.Add

	report.AddCheck(doctor.Binary("mailctl"))
	if keychainAvailable() {
		add("keychain", doctor.OK, "available, service mailctl")
	} else {
		add("keychain", doctor.Warn, "not available; credentials come from the environment only")
	}

	cfg, ok := doctorConfig(cfgPath, cfgSource, add)
	if ok {
		doctorCredentials(ctx, cfg, add)
		for _, d := range cfg.Domains {
			zone := d.ZoneName
			if zone == "" {
				zone = d.Name
			}
			if err := lookupNS(ctx, zone); err != nil {
				add("dns "+zone, doctor.Fail, err.Error())
			} else {
				add("dns "+zone, doctor.OK, "NS records resolve")
			}
		}
	}
	return report.Write(stdout, asJSON)
}

func doctorConfig(cfgPath, cfgSource string, add func(name, status, detail string)) (config.Config, bool) {
	if cfgSource == "" {
		add("config", doctor.Fail, errNoConfig().Error())
		return config.Config{}, false
	}
	cfg, err := config.Load(cfgPath, getenv)
	if err != nil {
		add("config", doctor.Fail, err.Error())
		return config.Config{}, false
	}
	add("config", doctor.OK, fmt.Sprintf("%s (from %s), %d domain(s)", cfgPath, cfgSource, len(cfg.Domains)))
	return cfg, true
}

// doctorCredentials reports where each needed credential comes from, never
// its value, then proves the provider tokens with one read-only call each.
func doctorCredentials(ctx context.Context, cfg config.Config, add func(name, status, detail string)) {
	credential := func(name string) string {
		value, source := lookupCredential(name)
		if value == "" {
			add(name, doctor.Fail, "set nowhere: export it or store it in the Keychain")
		} else {
			add(name, doctor.OK, "from "+source)
		}
		return value
	}

	if token := credential("CLOUDFLARE_API_TOKEN"); token != "" {
		apiCheck(add, "cloudflare api", verifyCloudflare(ctx, cfg, token))
	}
	if usesProvider(cfg, "purelymail") {
		if token := credential("PURELYMAIL_API_TOKEN"); token != "" {
			apiCheck(add, "purelymail api", verifyPurelymail(ctx, cfg, token))
		}
	}
	if usesProvider(cfg, "ms365") {
		for _, name := range []string{"MS365_TENANT_ID", "MS365_CLIENT_ID", "MS365_CLIENT_SECRET"} {
			credential(name)
		}
	}
	if usesProvider(cfg, "zoho") {
		for _, name := range []string{"ZOHO_CLIENT_ID", "ZOHO_CLIENT_SECRET", "ZOHO_REFRESH_TOKEN"} {
			credential(name)
		}
	}
	if usesProvider(cfg, "gworkspace") {
		for _, name := range []string{"GOOGLE_SERVICE_ACCOUNT_KEY", "GOOGLE_ADMIN_EMAIL"} {
			credential(name)
		}
	}
	if usesProvider(cfg, "resend") {
		credential("RESEND_API_KEY")
	}
	for _, d := range cfg.Domains {
		for _, m := range d.Mailboxes {
			if m.PasswordEnv == "" {
				continue
			}
			if value, source := lookupCredential(m.PasswordEnv); value == "" {
				add(m.PasswordEnv, doctor.Warn, m.Address+": set nowhere")
			} else {
				add(m.PasswordEnv, doctor.OK, m.Address+": from "+source)
			}
		}
	}
}

func apiCheck(add func(name, status, detail string), name string, err error) {
	if err != nil {
		add(name, doctor.Fail, err.Error())
		return
	}
	add(name, doctor.OK, "token accepted")
}

func usesProvider(cfg config.Config, provider string) bool {
	for _, d := range cfg.Domains {
		if slices.Contains(d.Mail.Providers, provider) {
			return true
		}
	}
	return false
}
