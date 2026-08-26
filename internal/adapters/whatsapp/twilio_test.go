package whatsapp

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"net/url"
	"sort"
	"strings"
	"testing"
)

// A correctly-signed request validates; a tampered one does not. The reference
// signature is computed the way Twilio documents it.
func TestValidateSignature(t *testing.T) {
	tr := NewTwilioTransport("AC123", "the-auth-token", "whatsapp:+14155238886")
	publicURL := "https://runtimex.example.com/v1/channels/whatsapp/inbound"
	form := url.Values{"From": {"whatsapp:+2348010000000"}, "Body": {"123456"}}

	// Reference signature.
	keys := make([]string, 0, len(form))
	for k := range form {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	sb.WriteString(publicURL)
	for _, k := range keys {
		sb.WriteString(k)
		sb.WriteString(form.Get(k))
	}
	mac := hmac.New(sha1.New, []byte("the-auth-token"))
	mac.Write([]byte(sb.String()))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	if !tr.ValidateSignature(publicURL, form, sig) {
		t.Error("a correctly-signed request failed validation")
	}
	if tr.ValidateSignature(publicURL, form, sig+"x") {
		t.Error("a tampered signature validated")
	}
	if tr.ValidateSignature(publicURL+"/evil", form, sig) {
		t.Error("a different URL validated against the same signature")
	}
	if tr.ValidateSignature(publicURL, form, "") {
		t.Error("an empty signature validated")
	}
}
