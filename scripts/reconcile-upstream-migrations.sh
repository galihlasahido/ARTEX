#!/usr/bin/env bash
#
# One-off: reconcile an EXISTING ARTEX database for the upstream merge (dev
# >= 3afd616) that renumbered migrations.
#
#   Our migrations      0017_users / 0018_task_access / 0019_company_owner /
#                       0020_intercept_command_target
#   move to             0020 / 0021 / 0022 / 0023          (content unchanged ->
#                                                            checksums preserved)
#   Upstream's new      0017_legacy_fact_capture_provenance /
#                       0018_chat_bridge_share_text /
#                       0019_chat_bridge_approvals
#   are applied and recorded at 0017 / 0018 / 0019.
#
# Without this, the merged binary fails closed at startup: the DB records
# version 17 = 0017_users.sql but the binary ships 0017_legacy_fact... at 17
# (name mismatch). After renumbering, upstream's 17-19 are pending below the
# newest applied (23), which the migration runner also refuses -- so they must
# be applied here, before the new binary starts.
#
# Safe to re-run: it verifies the DB is in the expected pre-merge state, backs
# up first, and does everything in ONE transaction. If the DB is already
# reconciled it exits cleanly.
#
# USAGE (from the repo root, on the merged branch, Postgres up):
#   docker compose stop artex
#   ./scripts/reconcile-upstream-migrations.sh          # prompts to confirm
#   docker compose up -d --build artex
#
# ./scripts/reconcile-upstream-migrations.sh --yes      # skip the prompt
# ARTEX_BACKUP_DIR=/path ./scripts/reconcile-upstream-migrations.sh   # backup dir

set -euo pipefail

MIG="db/migrations"
BACKUP_DIR="${ARTEX_BACKUP_DIR:-.}"
ASSUME_YES=0
[ "${1:-}" = "--yes" ] && ASSUME_YES=1

# Renamed (ours): NEW version -> file slug. Content is byte-identical to the old
# file, so the recorded checksum does not change; only version + name are updated.
RENAME_20="0020_users:17:0017_users.sql"
RENAME_21="0021_task_access:18:0018_task_access.sql"
RENAME_22="0022_company_owner:19:0019_company_owner.sql"
RENAME_23="0023_intercept_command_target:20:0020_intercept_command_target.sql"

# New (upstream): version -> file slug. Applied and recorded here.
NEW_17="17:0017_legacy_fact_capture_provenance"
NEW_18="18:0018_chat_bridge_share_text"
NEW_19="19:0019_chat_bridge_approvals"

psql() { docker compose exec -T postgres psql -U artex -d artex -v ON_ERROR_STOP=1 "$@"; }
q() { psql -tAc "$1"; }
sum() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
	else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

echo "== ARTEX migration reconciliation =="

# ---- preconditions -------------------------------------------------------
[ -d "$MIG" ] || { echo "FATAL: $MIG not found. Run from the repo root."; exit 1; }
for slug in 0017_legacy_fact_capture_provenance 0018_chat_bridge_share_text \
	0019_chat_bridge_approvals 0020_users 0021_task_access 0022_company_owner \
	0023_intercept_command_target; do
	[ -f "$MIG/$slug.sql" ] || { echo "FATAL: $MIG/$slug.sql missing -- are you on the merged branch (dev >= 3afd616)?"; exit 1; }
done

docker compose ps postgres 2>/dev/null | grep -q postgres || { echo "FATAL: the postgres service is not running."; exit 1; }

# Already reconciled? (idempotent no-op)
if [ "$(q "SELECT name FROM schema_migrations WHERE version=17")" = "0017_legacy_fact_capture_provenance.sql" ]; then
	echo "Already reconciled (version 17 = fact-provenance). Nothing to do."
	exit 0
fi

# Must be in the expected pre-merge state, or abort untouched.
expect() {
	local got
	got="$(q "SELECT name FROM schema_migrations WHERE version=$1")"
	[ "$got" = "$2" ] || { echo "FATAL: version $1 = '${got:-<none>}', expected '$2'. DB is not in the expected pre-merge state; aborting without changes."; exit 1; }
}
expect 17 "0017_users.sql"
expect 18 "0018_task_access.sql"
expect 19 "0019_company_owner.sql"
expect 20 "0020_intercept_command_target.sql"
for v in 21 22 23; do
	[ -z "$(q "SELECT 1 FROM schema_migrations WHERE version=$v")" ] || { echo "FATAL: version $v already present; aborting."; exit 1; }
done
echo "Precondition OK: DB holds the pre-merge 0017-0020 layout."

if [ "$ASSUME_YES" -ne 1 ]; then
	echo
	echo "This will BACK UP the database, then renumber 0017-0020 -> 0020-0023 and"
	echo "apply upstream's 0017-0019 (fact-provenance + chat-bridge) in one transaction."
	printf "Proceed? [y/N] "
	read -r reply
	case "$reply" in y | Y | yes | YES) ;; *) echo "Aborted."; exit 1 ;; esac
fi

# ---- backup --------------------------------------------------------------
mkdir -p "$BACKUP_DIR"
ts="$(date +%Y%m%d-%H%M%S)"
bak="$BACKUP_DIR/artex-db-backup-$ts.sql.gz"
echo "Backing up database -> $bak ..."
docker compose exec -T postgres pg_dump -U artex -d artex | gzip >"$bak"
echo "Backup written: $bak ($(du -h "$bak" | cut -f1)). Keep it until the new binary starts cleanly."

# ---- reconcile (single transaction) --------------------------------------
echo "Reconciling schema_migrations and applying upstream 0017-0019 ..."
{
	echo "BEGIN;"
	# Renumber ours DESCENDING so a new version never collides with an existing PK.
	for r in "$RENAME_23" "$RENAME_22" "$RENAME_21" "$RENAME_20"; do
		newslug="${r%%:*}"; rest="${r#*:}"; oldv="${rest%%:*}"; oldname="${rest#*:}"
		newv="$((10#${newslug%%_*}))" # "0020" -> 20 (decimal, no leading-zero literal)
		echo "UPDATE schema_migrations SET version=$newv, name='$newslug.sql' WHERE version=$oldv AND name='$oldname';"
	done
	# Apply upstream's new migrations and record them (checksum from the file,
	# exactly what the binary recomputes and verifies).
	for nf in "$NEW_17" "$NEW_18" "$NEW_19"; do
		v="${nf%%:*}"; slug="${nf#*:}"
		echo "-- migration $v ($slug.sql)"
		cat "$MIG/$slug.sql"
		echo
		echo "INSERT INTO schema_migrations(version,name,checksum) VALUES ($v,'$slug.sql','$(sum "$MIG/$slug.sql")');"
	done
	echo "COMMIT;"
} | psql

# ---- verify --------------------------------------------------------------
echo "Verifying final state ..."
bad="$(q "
  WITH want(version,name) AS (VALUES
    (17,'0017_legacy_fact_capture_provenance.sql'),
    (18,'0018_chat_bridge_share_text.sql'),
    (19,'0019_chat_bridge_approvals.sql'),
    (20,'0020_users.sql'),(21,'0021_task_access.sql'),
    (22,'0022_company_owner.sql'),(23,'0023_intercept_command_target.sql'))
  SELECT count(*) FROM want w
  LEFT JOIN schema_migrations m ON m.version=w.version AND m.name=w.name
  WHERE m.version IS NULL;")"
if [ "$bad" != "0" ]; then
	echo "FATAL: verification failed ($bad expected rows missing/mismatched). Restore from $bak."
	exit 1
fi
echo "OK: schema_migrations now runs 1..23 with the merged names."
echo
echo "Next: docker compose up -d --build artex"
echo "The merged binary will find every migration already applied and start cleanly."
