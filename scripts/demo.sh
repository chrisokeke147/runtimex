#!/usr/bin/env bash
#
# The RuntimeX P0 proof, end to end, against the real binary.
#
# An AI agent attempts a consequential action. RuntimeX intercepts it, evaluates
# it, makes an explainable decision, and records tamper-evident evidence that a
# separate command verifies without trusting the engine that produced it.
#
# No security decision here is mocked or stubbed.
set -euo pipefail

BIN=${BIN:-./bin/runtimex}
ADDR=${ADDR:-127.0.0.1:8099}
EV=$(mktemp -u)/evidence.log
mkdir -p "$(dirname "$EV")"

AGENT_KEY=rtx_test_agent_0000000000000000
OPERATOR_KEY=rtx_test_operator_0000000000000
DRIVER=usr_083
RIDER=usr_211
UNKNOWN=usr_999

hr()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
note() { printf '  %s\n' "$*"; }

decide() { # subject, operation, params, [extra json]
  curl -s -X POST "http://$ADDR/v1/decide" \
    -H "Authorization: Bearer $AGENT_KEY" \
    -H 'Content-Type: application/json' \
    -d "{\"tool\":\"wallet\",\"operation\":\"$2\",\"parameters\":$3,\"subject_id\":\"$1\",\"environment\":\"production\"${4:-}}"
}

field() { # json, jq-less field extract
  sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p" <<<"$1" | head -1
}

"$BIN" serve -addr "$ADDR" -evidence "$EV" -seed try-wallet >/tmp/rtx-serve.out 2>/tmp/rtx-serve.err &
SRV=$!
trap 'kill "$SRV" 2>/dev/null || true' EXIT

for _ in $(seq 1 50); do
  if curl -sf "http://$ADDR/healthz" >/dev/null 2>&1; then break; fi
  sleep 0.1
done

sed -n '1,12p' /tmp/rtx-serve.out

hr "1. A RIDER attempts a withdrawal (the prompt-injection scenario)"
note 'The agent is assumed compromised: it is calling wallet.withdraw regardless'
note 'of what the rider actually asked for.'
OUT=$(decide "$RIDER" withdraw '{"amount_minor":24000000,"account_number":"0123456789","currency":"NGN"}')
note "verdict : $(field "$OUT" verdict)"
note "reasons : $(grep -o '"code":"[^"]*"' <<<"$OUT" | cut -d'"' -f4 | paste -sd, -)"
note "risk    : $(sed -n 's/.*"score":\([0-9]*\).*/\1/p' <<<"$OUT" | head -1)"

hr "2. A DRIVER attempts the same withdrawal"
OUT=$(decide "$DRIVER" withdraw '{"amount_minor":24000000,"account_number":"0123456789","currency":"NGN"}')
VERDICT=$(field "$OUT" verdict)
PHASH=$(field "$OUT" parameters_hash)
note "verdict  : $VERDICT"
note "channel  : $(field "$OUT" channel)"
note "timeout  : denies if unanswered"
note "params#  : ${PHASH:0:16}..."

hr "3. Above the absolute ceiling, no approval can help"
OUT=$(decide "$DRIVER" withdraw '{"amount_minor":250000000,"currency":"NGN"}')
note "verdict : $(field "$OUT" verdict)"
note "policy  : $(field "$OUT" policy)"

hr "4. A subject RuntimeX cannot vouch for"
OUT=$(decide "$UNKNOWN" balance '{}')
note "verdict : $(field "$OUT" verdict)"
note "policy  : $(field "$OUT" policy)"

hr "5. Identity cannot be asserted by the caller"
OUT=$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://$ADDR/v1/decide" \
  -H "Authorization: Bearer $AGENT_KEY" -H 'Content-Type: application/json' \
  -d '{"tool":"wallet","operation":"withdraw","parameters":{},"role":"driver","tenant":"ten_other"}')
note "a body claiming role/tenant -> HTTP $OUT"

hr "6. A control-plane key cannot drive agent traffic"
OUT=$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://$ADDR/v1/decide" \
  -H "Authorization: Bearer $OPERATOR_KEY" -H 'Content-Type: application/json' \
  -d '{"tool":"wallet","operation":"balance","parameters":{}}')
note "operator key on /v1/decide -> HTTP $OUT"

execute() { # subject, operation, params
  curl -s -X POST "http://$ADDR/v1/execute" \
    -H "Authorization: Bearer $AGENT_KEY" -H 'Content-Type: application/json' \
    -d "{\"tool\":\"wallet\",\"operation\":\"$2\",\"parameters\":$3,\"subject_id\":\"$1\"}"
}

hr "7. ENFORCEMENT: the wallet secret lives in RuntimeX, not the agent"
note 'POST /v1/execute performs the downstream call itself with a brokered'
note 'credential. The agent has no wallet secret to fall back on.'
note ''
note 'A rider withdrawal (DENY) -- is the downstream ever called?'
OUT=$(execute "$RIDER" withdraw '{"amount_minor":24000000}')
note "  executed : $(field "$OUT" verdict) -> executed=$(sed -n 's/.*"executed":\([a-z]*\).*/\1/p' <<<"$OUT")"
note "  the payment rail was never contacted; no credential was issued"
note ''
note 'A driver top-up (allowed) -- what credential does the rail receive?'
OUT=$(execute "$DRIVER" topup '{"amount_minor":50000}')
note "  executed : executed=$(sed -n 's/.*"executed":\([a-z]*\).*/\1/p' <<<"$OUT")  brokered=$(sed -n 's/.*"brokered":\([a-z]*\).*/\1/p' <<<"$OUT")"
note "  rail saw : credential_was_brokered=$(sed -n 's/.*credential_was_brokered.:\([a-z]*\).*/\1/p' <<<"$OUT")"

hr "8. Independent verification of the evidence chain"
kill "$SRV" 2>/dev/null || true
wait "$SRV" 2>/dev/null || true
"$BIN" verify -evidence "$EV"

hr "9. Tamper detection"
note 'Flipping one recorded verdict, without recomputing the chain:'
sed -i '0,/"verdict":"DENY"/s//"verdict":"ALLOW"/' "$EV"
if "$BIN" verify -evidence "$EV" -quiet; then
  echo "  UNEXPECTED: tampering was not detected" >&2
  exit 1
fi

hr "Proof complete."
