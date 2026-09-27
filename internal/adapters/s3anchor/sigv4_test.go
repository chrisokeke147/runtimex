package s3anchor

import (
	"encoding/hex"
	"net/http"
	"testing"
	"time"
)

// AWS's published example credentials (documentation values, not real keys).
const exampleSecret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"

// From the AWS documentation "Examples of how to derive a signing key for
// Signature Version 4".
func TestSigningKeyMatchesAWSExample(t *testing.T) {
	got := hex.EncodeToString(signingKey(exampleSecret, "20120215", "us-east-1", "iam"))
	const want = "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"
	if got != want {
		t.Fatalf("signing key\n got %s\nwant %s", got, want)
	}
}

// The "get-vanilla" case of the AWS SigV4 test suite.
func TestSignatureMatchesAWSGetVanilla(t *testing.T) {
	r, _ := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	r.Host = "example.amazonaws.com"
	at := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	sign(r, Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: exampleSecret}, "us-east-1", "service", EmptyPayloadHash, at)

	const want = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, " +
		"SignedHeaders=host;x-amz-date, " +
		"Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := r.Header.Get("Authorization"); got != want {
		t.Fatalf("authorization\n got %s\nwant %s", got, want)
	}
}

func TestURIEncoding(t *testing.T) {
	for in, want := range map[string]string{
		"anchors/2026 09/a+b.jsonl": "anchors/2026%2009/a%2Bb.jsonl",
		"~ok-._":                    "~ok-._",
	} {
		if got := uriEncode(in, false); got != want {
			t.Errorf("uriEncode(%q) = %q, want %q", in, got, want)
		}
	}
	if got := uriEncode("a/b", true); got != "a%2Fb" {
		t.Errorf("slash not encoded in query context: %q", got)
	}
}
