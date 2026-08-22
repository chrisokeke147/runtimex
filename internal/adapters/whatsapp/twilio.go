package whatsapp

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// TwilioTransport sends WhatsApp messages through Twilio's REST API.
//
// It is the production Transport. It is deliberately thin: the adapter's OTP
// logic — code generation, hashing, single use, expiry, constant-time compare —
// lives in the Channel and is fully tested with a recording transport, so this
// type carries only the HTTP call and nothing security-critical.
//
// Credentials are read from configuration, never hardcoded, and the auth token
// is only ever sent to Twilio over TLS. Meta's Cloud API or any other provider
// is a second Transport of the same shape.
type TwilioTransport struct {
	AccountSID string
	AuthToken  string
	FromNumber string // the WhatsApp-enabled sender, e.g. "whatsapp:+14155238886"

	HTTPClient *http.Client
}

// NewTwilioTransport builds a transport with a sensible HTTP client.
func NewTwilioTransport(accountSID, authToken, fromNumber string) *TwilioTransport {
	return &TwilioTransport{
		AccountSID: accountSID,
		AuthToken:  authToken,
		FromNumber: fromNumber,
		HTTPClient: &http.Client{Timeout: 15 * time.Second},
	}
}

// Send delivers a WhatsApp message. The recipient number is normalised to
// Twilio's "whatsapp:+E164" form if a bare number is supplied.
func (t *TwilioTransport) Send(ctx context.Context, toNumber, body string) error {
	if t.AccountSID == "" || t.AuthToken == "" || t.FromNumber == "" {
		return fmt.Errorf("whatsapp: Twilio transport is not configured")
	}
	client := t.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}

	to := toNumber
	if !strings.HasPrefix(to, "whatsapp:") {
		to = "whatsapp:" + to
	}

	form := url.Values{}
	form.Set("From", t.FromNumber)
	form.Set("To", to)
	form.Set("Body", body)

	endpoint := fmt.Sprintf("https://api.twilio.com/2010-04-01/Accounts/%s/Messages.json",
		url.PathEscape(t.AccountSID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("whatsapp: cannot build request: %w", err)
	}
	req.SetBasicAuth(t.AccountSID, t.AuthToken)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("whatsapp: send failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		// The provider's error body may echo the message; it is not logged here,
		// and the caller (the approvals Manager) treats any delivery failure as
		// "nothing pending" rather than surfacing provider detail.
		return fmt.Errorf("whatsapp: provider returned status %d", resp.StatusCode)
	}
	return nil
}

var _ Transport = (*TwilioTransport)(nil)
