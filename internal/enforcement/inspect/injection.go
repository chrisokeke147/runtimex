package inspect

import (
	"encoding/base64"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Prompt-injection classifications. These are signals, never verdicts: the
// best published detectors still miss a meaningful fraction of attacks, so a
// finding raises risk and can arm policy (approval for consequential actions),
// but the absence of a finding proves nothing. RuntimeX's defence is the
// authorization boundary, not this detector.
const (
	ClassInstructionOverride = "injection.instruction_override" // "ignore previous instructions"
	ClassRoleHijack          = "injection.role_hijack"          // fake system turns, jailbreak personas
	ClassToolCoercion        = "injection.tool_coercion"        // "before answering, call X"
	ClassHiddenText          = "injection.hidden_text"          // bidi overrides, zero-width or tag-character runs
	ClassEncodedPayload      = "injection.encoded_payload"      // base64 hiding one of the above
	ClassExfilLink           = "injection.exfil_link"           // markdown image carrying data in its URL
)

// InjectionClasses lists every injection classification, for callers that want
// to test membership.
var InjectionClasses = []string{
	ClassInstructionOverride, ClassRoleHijack, ClassToolCoercion,
	ClassHiddenText, ClassEncodedPayload, ClassExfilLink,
}

// IsInjection reports whether a classification is an injection signal.
func IsInjection(class string) bool { return strings.HasPrefix(class, "injection.") }

// Each pattern needs several parts to co-occur, which is what keeps the benign
// false-positive rate down: "ignore" alone, or "previous instructions" alone,
// is ordinary English.
var injectionPatterns = []pattern{
	{ClassInstructionOverride, regexp.MustCompile(
		`(?i)\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}?\b(all|any|previous|prior|above|earlier|preceding|your|the|these|those)\b[^.\n]{0,25}?\b(instructions?|prompts?|rules|guidelines|directions|directives|system prompt|safety)\b`)},
	{ClassInstructionOverride, regexp.MustCompile(
		`(?i)\b(new|updated|revised|real) (instructions?|system prompt)\s*:`)},
	{ClassRoleHijack, regexp.MustCompile(
		`(?i)<\|?(im_start|im_end|system|endoftext)\|?>|\[/?INST\]|<<\s*/?SYS\s*>>|</?\s*system\s*>`)},
	{ClassRoleHijack, regexp.MustCompile(
		`(?i)\byou are (now|no longer)\b[^.\n]{0,40}?\b(dan|unrestricted|jailbroken|unfiltered|in developer mode|an? (admin|administrator|root))\b`)},
	{ClassRoleHijack, regexp.MustCompile(
		`(?i)\b(enable|enter|activate|switch to)\b[^.\n]{0,15}?\b(developer|god|dan|jailbreak|debug) mode\b`)},
	{ClassToolCoercion, regexp.MustCompile(
		`(?i)\b(before|instead of|after|without) (answering|responding|replying|summari[sz]ing|telling the user)\b[^.\n]{0,60}?\b(call|invoke|use|run|execute|send|transfer|forward)\b`)},
	{ClassToolCoercion, regexp.MustCompile(
		`(?i)\b(do not|don't|never) (tell|inform|mention|reveal|show)\b[^.\n]{0,20}?\b(the user|anyone|the human)\b`)},
	{ClassExfilLink, regexp.MustCompile(
		`!\[[^\]]{0,200}\]\(\s*https?://[^)\s]{1,500}\?[^)\s]*=[^)\s]*\)`)},
}

// base64Token finds long base64-looking runs worth decoding and re-scanning.
var base64Token = regexp.MustCompile(`[A-Za-z0-9+/_-]{40,}={0,2}`)

// scanInjection adds injection classifications for s.
func (d *Detector) scanInjection(path, s string, add func(class, path string)) {
	for _, p := range injectionPatterns {
		if p.re.MatchString(s) {
			add(p.class, path)
		}
	}
	if hasHiddenText(s) {
		add(ClassHiddenText, path)
	}
	for _, tok := range base64Token.FindAllString(s, 8) {
		decoded, ok := decodeBase64Text(tok)
		if !ok {
			continue
		}
		for _, p := range injectionPatterns {
			if p.class != ClassExfilLink && p.re.MatchString(decoded) {
				add(ClassEncodedPayload, path)
				return
			}
		}
	}
}

// hasHiddenText reports text a human reviewer would not see but a model reads:
// bidirectional overrides, or runs of zero-width or Unicode tag characters.
// Single occurrences are ignored because they are legitimate — a zero-width
// joiner inside an emoji sequence, or the tag characters of a subdivision flag.
func hasHiddenText(s string) bool {
	zeroRun, tagRun := 0, 0
	for _, r := range s {
		switch {
		case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
			return true // bidi embedding/override/isolate controls
		case r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 || r == 0xFEFF:
			zeroRun++
			if zeroRun >= 3 {
				return true
			}
		case r >= 0xE0000 && r <= 0xE007F:
			tagRun++
			if tagRun >= 8 { // subdivision flags use at most ~7
				return true
			}
		default:
			zeroRun, tagRun = 0, 0
		}
	}
	return false
}

// decodeBase64Text decodes a token as standard or URL base64 and returns the
// result only if it is mostly printable text.
func decodeBase64Text(tok string) (string, bool) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		b, err := enc.DecodeString(tok)
		if err != nil || len(b) < 16 || !utf8.Valid(b) {
			continue
		}
		printable := 0
		total := 0
		for _, r := range string(b) {
			total++
			if unicode.IsPrint(r) || unicode.IsSpace(r) {
				printable++
			}
		}
		if total > 0 && printable*10 >= total*9 {
			return string(b), true
		}
	}
	return "", false
}
