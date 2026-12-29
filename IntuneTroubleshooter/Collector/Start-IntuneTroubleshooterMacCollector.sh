#!/bin/bash
#
# IntuneTroubleshooter: collector for macOS. DRAFT for learning (phase 0 of docs/MACOS-PLAN.md).
#
# Collects what a report about this Mac would need, and writes one ZIP on this Mac:
#   /Library/Logs/IntuneTroubleshooter/MacDiagnostics.zip
#
# It only reads: it changes no setting, installs nothing and uploads nothing. Its endpoint test opens connections to the
# Microsoft and Apple addresses listed below and sends no data about the Mac or its user.
# Values in profiles and in the Platform SSO status are filtered in memory, before anything is saved: a value is kept only
# when its name is on a list of safe names. When the filter can't run, those parts aren't collected at all.
#
# By hand:  sudo /bin/bash Start-IntuneTroubleshooterMacCollector.sh [--apple-log HOURS] [--no-network-test]
# By Intune: a shell script that runs as root (not as the signed-in user), then "Collect logs" with the path above.
#
# Written for the bash 3.2 that macOS includes. See docs/MACOS-COLLECTOR.md.

COLLECTOR_VERSION='0.1.10'
LIST_DATE='2026-12-28'          # the day the endpoint list was checked

# ---------- settings: Intune gives a script no arguments, so change these when it runs from there ----------
ENDPOINT_TEST=1                 # 1: test the addresses below. 0: no connections at all
APPLE_LOG_HOURS=0               # hours of Apple's own log for device management and single sign-on; 0: not collected
LOG_BUDGET_KB=12288             # the most to take from each log folder, newest files first
APPLE_LOG_KB=20480              # the most to take from Apple's log
ZIP_LIMIT_KB=56320              # Intune's Collect logs takes 60 MB; above this, Apple's log is left out

PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
unset BASH_ENV ENV CDPATH
umask 077
set -u
set -m                          # each background job gets its own process group, so a timeout can end all of it

OUT_DIR='/Library/Logs/IntuneTroubleshooter'
ZIP_NAME='MacDiagnostics.zip'
WORK=''
RUNNING=''

say() { printf '%s\n' "$*"; }
stop() { printf 'IntuneTroubleshooter: %s\n' "$*" >&2; exit 1; }
# Only this script's own private folder is ever deleted, and only below it. ":?" stops the script when a name is empty.
cleanup() {
  if [ -n "$RUNNING" ]; then kill -KILL -- "-$RUNNING" 2>/dev/null; fi
  case "$WORK" in /private/tmp/IntuneTroubleshooter.*) rm -rf "${WORK:?}" ;; esac
}
discard() { rm -f "${WORK:?}/${1:?}"; }
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
now_utc() { date -u '+%Y-%m-%dT%H:%M:%SZ'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --apple-log) shift; APPLE_LOG_HOURS="${1:-}" ;;
    --no-network-test) ENDPOINT_TEST=0 ;;
    -h|--help) say 'sudo /bin/bash Start-IntuneTroubleshooterMacCollector.sh [--apple-log HOURS] [--no-network-test]'; exit 0 ;;
    *) stop "Unknown option: $1. Use --help." ;;
  esac
  [ $# -gt 0 ] && shift
done
case "$APPLE_LOG_HOURS" in ''|*[!0-9]*|?????*) stop '--apple-log needs a whole number of hours, from 0 to 168.' ;; esac
APPLE_LOG_HOURS=$((10#$APPLE_LOG_HOURS))
[ "$APPLE_LOG_HOURS" -le 168 ] || stop '--apple-log needs a whole number of hours, from 0 to 168.'

[ "$(uname -s)" = 'Darwin' ] || stop 'This script runs on macOS only.'
[ "$(id -u)" -eq 0 ] || stop 'Run it with sudo: it has to read logs and profiles that only root can read.'
OS_VERSION="$(sw_vers -productVersion)"
OS_MAJOR="${OS_VERSION%%.*}"
case "$OS_MAJOR" in ''|*[!0-9]*) stop "The macOS version '$OS_VERSION' isn't recognised." ;; esac
[ "$OS_MAJOR" -ge 15 ] || stop "This Mac has macOS $OS_VERSION. macOS 15 or later is supported."

# The folder must be root's own: a link or a folder of another account could lead the ZIP somewhere else.
[ -L "$OUT_DIR" ] && stop "$OUT_DIR is a link, so nothing is written there."
if [ -e "$OUT_DIR" ]; then
  { [ -d "$OUT_DIR" ] && [ "$(stat -f '%u' "$OUT_DIR")" = '0' ]; } || stop "$OUT_DIR isn't a folder that belongs to root, so nothing is written there."
else
  mkdir "$OUT_DIR" || stop "$OUT_DIR couldn't be made."
fi
chown root:admin "$OUT_DIR" && chmod 750 "$OUT_DIR"

WORK="$(mktemp -d /private/tmp/IntuneTroubleshooter.XXXXXXXX)" || stop 'No private folder could be made.'
PKG="$WORK/package"
ITEMS="$WORK/items.tsv"
FILTER="$WORK/filter.js"
mkdir "$PKG" "$PKG/commands" "$PKG/logs" "$WORK/net" || stop 'No private folder could be made.'
: > "$ITEMS"
STARTED="$(now_utc)"

# ---------- the filter: JavaScript for macOS's own osascript. Reads standard input, writes standard output ----------
cat > "$FILTER" <<'EOF_FILTER'
// --- macOS bridge (begin) ---
ObjC.import('Foundation');
function toText(data) {
  if (data.isNil()) return '';
  var s = $.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding);
  if (s.isNil()) s = $.NSString.alloc.initWithDataEncoding(data, $.NSISOLatin1StringEncoding);
  return ObjC.unwrap(s) || '';
}
function readStdin() { return toText($.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile); }
function readFile(path) { var d = $.NSData.dataWithContentsOfFile(path); return d.isNil() ? '' : toText(d); }
// --- macOS bridge (end) ---

// Names whose values are safe to keep, for every payload.
var STRUCT = set('ProfileDisplayName ProfileIdentifier ProfileInstallDate ProfileUUID ProfileVersion ProfileType ProfileOrganization ' +
  'ProfileVerificationState ProfileRemovalDisallowed PayloadType PayloadIdentifier PayloadUUID PayloadVersion PayloadDisplayName ' +
  'PayloadOrganization PayloadEnabled PayloadScope PayloadRemovalDisallowed');
// Settings whose values are safe to keep, by payload type. Names from Apple's published schemas
// (github.com/apple/device-management). True and false are kept for every setting. A name ending in "!" is an address:
// only its scheme and host are kept.
var SAFE = {
  'com.apple.MCX.FileVault2': set('Enable Defer DeferForceAtUserLoginMaxBypassAttempts DeferDontAskAtUserLogout UseRecoveryKey ShowRecoveryKey ForceEnableInSetupAssistant'),
  'com.apple.security.FDERecoveryKeyEscrow': set('Location'),
  'com.apple.extensiblesso': set('ExtensionIdentifier TeamIdentifier Type URLs! Hosts AuthenticationMethod ScreenLockedBehavior DeniedBundleIdentifiers ' +
    'AccountDisplayName LoginFrequency AccountName FullName NewUserAuthenticationMethods NewUserAuthorizationMode UserAuthorizationMode FileVaultPolicy LoginPolicy UnlockPolicy ' +
    'OfflineGracePeriod AuthenticationGracePeriod browser_sso_interaction_enabled disable_explicit_app_prompt disable_explicit_app_prompt_and_autologin AppPrefixAllowList AppAllowList AppBlockList'),
  'com.apple.mobiledevice.passwordpolicy': set('maxFailedAttempts maxInactivity maxPINAgeInDays minComplexChars minLength pinHistory maxGracePeriod minutesUntilFailedLoginReset'),
  'com.apple.system-extension-policy': set('AllowedTeamIdentifiers AllowedSystemExtensionTypes AllowedSystemExtensions RemovableSystemExtensions NonRemovableSystemExtensions NonRemovableFromUISystemExtensions'),
  'com.apple.security.firewall': set('BundleID'),
  'com.apple.applicationaccess': set('enforcedSoftwareUpdateDelay enforcedSoftwareUpdateMajorOSDeferredInstallDelay enforcedSoftwareUpdateMinorOSDeferredInstallDelay enforcedSoftwareUpdateNonOSDeferredInstallDelay'),
  'com.apple.wifi.managed': set('SSID_STR EncryptionType ProxyType'),
  'com.apple.mdm': set('ServerURL! CheckInURL! AccessRights ServerCapabilities EnrollmentMode Topic IdentityCertificateUUID'),
  'com.apple.security.acme': set('DirectoryURL! KeySize KeyType'),
  'com.apple.security.scep': set('URL! Keysize'),
  // Microsoft AutoUpdate, from Microsoft's page about its preferences (learn.microsoft.com/microsoft-365-apps/mac/mau-preferences).
  'com.microsoft.autoupdate2': set('ChannelName HowToCheck UpdateCheckInterval UpdateCheckFrequency UpdaterOptimization OptionalUpdatesDeferralsDays ManifestServer! UpdateCache! ' +
    'UpdateDeadline.DaysBeforeForcedQuit UpdateDeadline.StartAutomaticUpdates UpdateDeadline.FinalCountDown')
};
// Names kept in the text of "app-sso platform -s" and "profiles show -type enrollment". The names themselves are Unverified
// until this has run on a Mac: a name that isn't here is shown without its value.
var FIELDS = set('extensionIdentifier teamIdentifier loginType protocolVersion sdkVersionString version created lastEncryptionKeyChange authGracePeriodStart ' +
  'encryptionAlgorithm signingAlgorithm fileVaultPolicy loginPolicy unlockPolicy loginFrequency offlineGracePeriod newUserAuthorizationMode userAuthorizationMode ' +
  'state lastLoginDate received expiration issuer! accountDisplayName accountName fullName ' +
  'configurationURL! configurationWebURL! organizationName skipSetup languageCode regionCode mdmProtocolVersion');

function set(words) { var o = {}; words.split(' ').forEach(function (w) { var a = /!$/.test(w); o[(a ? w.slice(0, -1) : w).toLowerCase()] = a ? 'address' : 'text'; }); return o; }
function own(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
// A FileVault recovery key: six groups of four. It is never expected; this is a safety net.
function noKeys(s) { return String(s).replace(/[A-Z0-9]{4}(-[A-Z0-9]{4}){5}/g, '(recovery key removed)'); }
function address(s) {
  var m = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/(?:[^\/@?#]*@)?([^\/?#:]+)(:\d+)?([^?#]*)/.exec(s);
  if (!m) return '(not collected: address)';
  var path = /^\/[0-9a-fA-F-]{36}(\/v2\.0)?\/?$/.test(m[4]) ? m[4] : '';      // the tenant's ID, which names the tenant
  return m[1] + '://' + m[2] + (m[3] || '') + path;
}
function safeText(s, kind) {
  s = String(s);
  if (kind === 'address' || /:\/\//.test(s)) return address(s);
  return noKeys(s.length > 256 ? s.slice(0, 256) + '...' : s);
}
function safeName(k) { return /^[A-Za-z0-9_][A-Za-z0-9_ .\-]{0,127}$/.test(k) ? noKeys(k) : '(name not collected)'; }

// ----- property lists, as XML -----
// Only the elements of a property list are read. The DOCTYPE line is skipped and nothing it names is loaded.
function parsePlist(xml) {
  var re = /<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<!DOCTYPE[^>]*>|<(\/?)([A-Za-z]+)[^>]*?(\/?)>|([^<]+)/g, m, stack = [], root, text = '', leaf = null;
  var LEAF = { string: 1, integer: 1, real: 1, date: 1, data: 1, key: 1 };
  function dec(s) { return s.replace(/&(#x[0-9a-fA-F]+|#\d+|lt|gt|amp|quot|apos);/g, function (a, e) { if (e.charAt(0) === '#') return String.fromCodePoint(e.charAt(1) === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10)); return { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" }[e]; }); }
  function put(node) {
    if (!stack.length) { root = node; return; }
    var top = stack[stack.length - 1];
    if (top.t === 'array') top.v.push(node);
    else { if (top.k == null) throw new Error('a value without a name'); top.v.push([top.k, node]); top.k = null; }
  }
  while ((m = re.exec(xml))) {
    if (m[4] != null) { if (leaf) text += m[4]; continue; }
    var tag = m[2]; if (!tag || tag === 'plist') continue;
    if (own(LEAF, tag)) {
      if (m[1]) {
        if (leaf !== tag) throw new Error('an element that closes without opening');
        if (tag !== 'key') put({ t: tag, v: tag === 'string' ? dec(text) : text.trim() });
        else if (stack.length) stack[stack.length - 1].k = dec(text); else throw new Error('a name outside a dictionary');
        leaf = null; text = '';
      } else if (m[3]) { if (tag !== 'key') put({ t: tag, v: '' }); }
      else { leaf = tag; text = ''; }
    } else if (tag === 'true' || tag === 'false') { if (!m[1]) put({ t: 'bool', v: tag === 'true' }); }
    else if (tag === 'dict' || tag === 'array') {
      if (m[1]) { var done = stack.pop(); if (!done || done.t !== tag) throw new Error('an element that closes without opening'); put(done); }
      else if (m[3]) put({ t: tag, v: [] });
      else stack.push({ t: tag, v: [], k: null });
    } else throw new Error('an element that a property list does not have');
  }
  if (stack.length || leaf || !root) throw new Error('not a whole property list');
  return root;
}
var KINDS = { string: 'text', integer: 'number', real: 'number', date: 'date', data: 'data' };
// "type" is the payload type around this value, "name" the name it has, "kind" how to keep it (nothing: don't).
function filterNode(n, type, name, kind) {
  if (n.t === 'dict') {
    var o = {}, extra = 1, typed = n.v.filter(function (p) { return p[0] === 'PayloadType' && p[1].t === 'string'; })[0], inside = typed ? typed[1].v : type;
    n.v.forEach(function (p) {
      var low = p[0].toLowerCase(), t2 = inside, allow = null, show = safeName(p[0]);
      // Preferences are grouped by the app they belong to: from there on, that app's list applies.
      if (inside === 'com.apple.ManagedClient.preferences' && name === 'PayloadContent') t2 = p[0];
      if (own(STRUCT, low)) allow = 'text'; else if (own(SAFE, t2) && own(SAFE[t2], low)) allow = SAFE[t2][low]; else if (kind) allow = kind;
      if (own(o, show)) show += ' (' + (++extra) + ')';
      o[show] = filterNode(p[1], t2, p[0], allow);
    });
    return o;
  }
  if (n.t === 'array') return n.v.map(function (x) { return filterNode(x, type, name, kind); });
  if (n.t === 'bool') return n.v;
  if (!kind || n.t === 'data') return '(not collected: ' + KINDS[n.t] + ')';
  if (n.t === 'integer' || n.t === 'real') { var v = Number(n.v); return isFinite(v) ? v : '(not collected: number)'; }
  return safeText(n.v, kind);
}
function profiles(text) { return JSON.stringify(filterNode(parsePlist(text), null, null, null), null, 2) + '\n'; }

// ----- text with one name and value on a line -----
function fields(text) {
  if (/^\s*<\?xml|^\s*<plist/.test(text)) return profiles(text);
  return text.split(/\r?\n/).map(function (line) {
    if (/^[\s{}()\[\],;]*$/.test(line)) return line;
    if (/^\s*(null|\(null\)|nil|none)\s*$/i.test(line)) return line;      // a heading with nothing under it: an answer, not a value
    var m = /^(\s*)"?([A-Za-z0-9_][A-Za-z0-9_ .\-]{0,63}?)"?(\s+=\s+|\s*:(?:\s+|$))(.*?)\s*([;,]?)$/.exec(line);
    if (!m) return '(line not collected: ' + line.trim().length + ' characters)';
    var raw = m[4], v = raw.replace(/^"([\s\S]*)"$/, '$1'), low = m[2].toLowerCase(), out;
    if (/^[\s{}()\[\]]*$/.test(raw)) out = raw;
    else if (/^(true|false|yes|no|0|1|null|\(null\))$/i.test(v)) out = raw;
    else if (/^\d{4}-\d\d-\d\d([T ]\d\d:\d\d(:\d\d(\.\d+)?)?)?\s*(Z|[+-]\d\d:?\d\d)?$/.test(v)) out = raw;
    else if (own(FIELDS, low)) out = safeText(v, FIELDS[low]);
    else out = '(not collected)';
    return m[1] + safeName(m[2]) + m[3] + out + m[5];
  }).join('\n');
}

// ----- JSON from system_profiler: everything but names that can hold a secret -----
function json(text) {
  function walk(v) {
    if (Array.isArray(v)) return v.map(walk);
    if (v && typeof v === 'object') { var o = {}; Object.keys(v).forEach(function (k) { o[k] = /pass|secret|token|psk|shared|credential|proxy_?user/i.test(k) ? '(not collected)' : walk(v[k]); }); return o; }
    return typeof v === 'string' ? (/:\/\//.test(v) ? address(v) : noKeys(v)) : v;
  }
  return JSON.stringify(walk(JSON.parse(text)), null, 2) + '\n';
}

// ----- InstallHistory.plist: what was installed on this Mac, and when -----
// One entry on a line. An entry whose packages are all Apple's is counted and left out: updates of macOS and its own
// content are not what the setup of a Mac is about, and they can be thousands.
function history(text) {
  var list = parsePlist(text), left = 0, out = [];
  if (list.t !== 'array') throw new Error('the history is not a list');
  list.v.forEach(function (n) {
    if (n.t !== 'dict') throw new Error('an entry of the history is not a dictionary');
    var o = {}; n.v.forEach(function (p) { o[p[0]] = p[1]; });
    function one(k) { return o[k] && (o[k].t === 'string' || o[k].t === 'date') ? safeText(o[k].v, 'text') : null; }
    var ids = o.packageIdentifiers && o.packageIdentifiers.t === 'array' ? o.packageIdentifiers.v.filter(function (x) { return x.t === 'string'; }).map(function (x) { return safeText(x.v, 'text'); }) : [];
    if (ids.length && ids.every(function (x) { return /^com\.apple\./.test(x); })) { left++; return; }
    out.push(JSON.stringify({ date: one('date'), name: one('displayName'), version: one('displayVersion'), by: one('processName'), packages: ids.slice(0, 5) }));
  });
  return '{"schemaVersion":1,"total":' + list.v.length + ',"appleLeftOut":' + left + ',"entries":[\n' + out.join(',\n') + '\n]}\n';
}

// ----- updates of macOS: what macOS itself keeps about them -----
// Each reads one property list and takes only the names listed here. Everything else, such as the keys of the declarations,
// which hold IDs of the tenant's policies, is left out.
function dict(n) { var o = {}; if (n && n.t === 'dict') n.v.forEach(function (p) { o[p[0]] = p[1]; }); return o; }
function plain(n) { return !n ? null : n.t === 'bool' ? n.v : n.t === 'integer' || n.t === 'real' ? Number(n.v) : n.t === 'string' || n.t === 'date' ? safeText(n.v, 'text') : null; }
function product(n) { var v = plain(n); return typeof v === 'string' && /^MSU_UPDATE_[A-Za-z0-9._()-]+$/.test(v) ? v : null; }
function lines(name, list) { return '"' + name + '":[' + (list.length ? '\n' + list.map(function (o) { return JSON.stringify(o); }).join(',\n') + '\n' : '') + ']'; }
// journal.plist: what "softwareupdate --history" lists, with times in UTC instead of in the Mac's own way to write a date.
function updateJournal(text) {
  var list = parsePlist(text); if (list.t !== 'array') throw new Error('the list of updates is not a list');
  return '{"schemaVersion":1,' + lines('entries', list.v.map(function (n) { var o = dict(n); return { date: plain(o.installDate), title: plain(o.title), version: plain(o.version), product: product(o.productKey), macOS: plain(o.__isMobileSoftwareUpdate) === true, state: plain(o.__installState) }; })) + '}\n';
}
// com.apple.SoftwareUpdate.plist: how updates are set, when macOS last looked for them, and what it offers now.
var UPDATE_SET = 'AutomaticCheckEnabled AutomaticDownload AutomaticallyInstallMacOSUpdates ConfigDataInstall CriticalUpdateInstall LastSuccessfulDate LastFullSuccessfulDate LastSuccessfulMSUScanDate ' +
  'LastBackgroundSuccessfulDate LastResultCode LastSessionSuccessful LastAttemptSystemVersion ManagedProductMarketingVersion ManagedDoItLaterDeferralCount MaximumManagedDoItLaterDeferralCount';
function updatePreferences(text) {
  var root = parsePlist(text), o = dict(root), values = {}, first = dict(o.FirstOfferDateDictionary); if (root.t !== 'dict') throw new Error('the preferences are not a dictionary');
  UPDATE_SET.split(' ').forEach(function (k) { if (own(o, k)) values[k] = plain(o[k]); });
  var offered = o.RecommendedUpdates && o.RecommendedUpdates.t === 'array' ? o.RecommendedUpdates.v.map(function (n) { var u = dict(n); return { name: plain(u['Display Name']), version: plain(u['Display Version']), product: product(u['Product Key']), macOS: plain(u.MobileSoftwareUpdate) === true }; }) : null;
  return '{"schemaVersion":1,"values":' + JSON.stringify(values) + ',"offeredListed":' + (offered !== null) + ',' + lines('offered', offered || []) + ',' +
    lines('firstOffered', Object.keys(first).filter(function (k) { return product({ t: 'string', v: k }); }).map(function (k) { return { product: k, date: plain(first[k]) }; })) + '}\n';
}
// SoftwareUpdateDDMStatePersistence.plist: the versions that declarations of the MDM server ask for, and by when. The time
// is the Mac's local time. Only the version, the build and the time are taken, never the key or an address.
function updateDeclarations(text) {
  var root = parsePlist(text), f = dict(dict(root).SUCorePersistedStatePolicyFields), set = dict(f.SUCoreDDMDeclarationGlobalSettings), settings = {};
  if (root.t !== 'dict') throw new Error('the state of the declarations is not a dictionary');
  function list(n) { return n && n.t === 'dict' ? n.v.map(function (p) { var d = dict(p[1]); return { version: plain(d.TargetOSVersion), build: plain(d.TargetBuildVersion), localTime: plain(d.TargetLocalDateTime) }; }) : []; }
  Object.keys(set).forEach(function (k) { if (/^[A-Za-z]{1,64}$/.test(k) && (set[k].t === 'bool' || set[k].t === 'integer')) settings[k] = plain(set[k]); });
  return '{"schemaVersion":1,"recognised":' + (own(dict(root), 'SUCorePersistedStatePolicyFields')) + ',"settings":' + JSON.stringify(settings) + ',' + lines('active', list(f.Declarations)) + ',' + lines('invalid', list(f.invalidDeclarations)) + '}\n';
}

// ----- Microsoft AutoUpdate's log: updates of the Microsoft 365 apps -----
// One line for each record the module reads: the time as the log has it, a name and the values listed here, each only in the
// form it is known in ("?" stands for another form). Left out: addresses, folders, the details of an error, and every other
// record, among them the many errors AutoUpdate writes while all is well. A name with a dot is the log's own.
var MAU = { app: /^[A-Za-z][A-Za-z0-9]{1,15}$/, version: /^\d[A-Za-z0-9.]{0,47}$/, update: /^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$/, word: /^[A-Za-z][A-Za-z0-9]{0,47}$/, number: /^-?\d{1,12}$/, name: /^[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,79}$/, utc: /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/ };
function autoupdate(text) {
  var out = [], files = {}, apps = {}, why = {}, first = null, last = null, n = 0;
  function utc(s) { var m = /^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d) \+0000$/.exec(s); return m ? m[1] + 'T' + m[2] + 'Z' : s; }
  function put(when, name, list) {
    out.push(when + ' ' + name + list.map(function (x) {
      if (x[2] == null || x[2] === '' || x[2] === '(null)') return '';
      var v = String(x[2]), good = MAU[x[1]].test(v);
      return ' ' + x[0] + '=' + (!good ? '?' : / /.test(v) ? '"' + v + '"' : v);
    }).join(''));
  }
  function file(s) { var m = /([^\/"\s]+\.pkg)(?=["\s]|\. |$)/.exec(s); return m ? m[1] : null; }
  text.split(/\r?\n/).forEach(function (line) {
    var m = /^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \[[^\]]+\] <\w+> (.*)$/.exec(line), w, r, j, p, e, x, id;
    if (!m) return;
    w = m[1]; n++; if (!first) first = w; last = w;
    if ((r = /^[0-9A-Fa-f-]{36}: App at (.*\/)([^\/]+) updated\. Old Version: (.+?), (.+?)\s+New Version: (.+?), (.+)$/.exec(m[2])))
      return put(w, 'AppUpdated', [['App', 'name', r[2]], ['Clone', 'word', /\/Clones\.noindex\//.test(r[1]) ? 'YES' : 'NO'], ['Old', 'version', r[3]], ['OldShort', 'version', r[4]], ['New', 'version', r[5]], ['NewShort', 'version', r[6]]]);
    r = /^([A-Za-z]+(?:\.[A-Za-z]+)*): (\{.*\})\s*$/.exec(m[2]); if (!r) return;
    try { j = JSON.parse(r[2]); } catch (x1) { return; }
    p = typeof j.Payload === 'string' ? j.Payload : ''; e = typeof j.Error === 'string' ? j.Error : ''; id = j.UpdateID;
    var app = ['AppID', 'app', j.AppID || apps[id]], update = ['UpdateID', 'update', id], from = ['BundleVersion', 'version', j.BundleVersion], to = ['TargetVersion', 'version', j.TargetVersion || j.UpdateVersion];
    if (r[1] === 'UpdateFinder.AcceptedTarget') put(w, r[1], [app, from, to, ['TargetChannel', 'word', j.TargetChannel]]);
    else if (r[1] === 'DownloadTask.DownloadBegin') {
      apps[id] = j.AppID; if (j.UpdatePkg) { files[j.UpdatePkg] = id; delete why[j.UpdatePkg]; }
      put(w, r[1], [app, update, from, to, ['TargetChannel', 'word', j.TargetChannel]]);
    } else if (r[1] === 'DownloadTask.DownloadSuccess') put(w, r[1], [app, update, ['UpdaterSize', 'number', j.UpdaterSize]]);
    else if (r[1] === 'InstallUpdatesTask.UpdateStatus') put(w, r[1], [app, update, ['Operation', 'word', j.Operation], ['Success', 'word', j.Success], ['Timeout', 'word', j.Timeout]]);
    else if (r[1] === 'InstallUpdatesTask.RestoreClone') put(w, r[1], [app, update, ['Operation', 'word', j.Operation], ['Success', 'word', j.Success], ['onAppClose', 'word', j.onAppClose]]);
    else if (r[1] === 'FBA.UpdateFound' && (x = /HowToCheck: (\w+)/.exec(p))) put(w, r[1], [['HowToCheck', 'word', x[1]]]);
    else if ((x = /^Changing lastUpdate from .* to (.+)$/.exec(p))) put(w, 'LastUpdate', [['Utc', 'utc', utc(x[1])]]);
    else if ((x = /^No applicable updates found - (.+)$/.exec(p))) put(w, 'NoUpdate', [['AppID', 'app', x[1]]]);
    else if ((x = /^Removing forced update schedule for app: (.+)$/.exec(p))) put(w, 'ForcedUpdateRemoved', [['AppID', 'app', x[1]]]);
    else if (/^Application Forced Update Schedule: \{/.test(p)) {
      var one = /([A-Za-z0-9]+) =\s+\{([^{}]*)\}/g, list = [], y;
      while ((x = one.exec(p))) { y = {}; x[2].replace(/(ForcedUpdate(?:Date|Version)) = "?([^";]+)"?;/g, function (a, k, v) { y[k] = v; }); list.push([x[1], y]); }
      put(w, 'ForcedUpdateSchedule', [['Apps', 'number', (p.match(/ =\s+\{/g) || []).length]]);
      list.forEach(function (z) { put(w, 'ForcedUpdate', [['AppID', 'app', z[0]], ['TargetVersion', 'version', z[1].ForcedUpdateVersion || '?'], ['Utc', 'utc', utc(z[1].ForcedUpdateDate || '?')]]); });
    } else if (r[1] === 'ErrorsAndWarnings' && e) {
      var name = file(e), code = /ErrorCode = "?(-?\d+)"?;/.exec(e) || / Code=(-?\d+)/.exec(e) || /Error: (-?\d+) - /.exec(e), area = /ErrorDomain = "?([A-Za-z]+)"?;/.exec(e) || /Error Domain=([A-Za-z]+)/.exec(e) || /Error: -?\d+ - ([A-Za-z]+)/.exec(e);
      var fault = [['ErrorDomain', 'word', area && area[1]], ['ErrorCode', 'number', code && code[1]]];
      if (!id && /^Failed to download /.test(e)) { x = / Code=-?\d+ "([^"]*)"/.exec(e); if (name && x) why[name] = x[1].replace(/\.$/, ''); }
      else if (!id && /^Download Attempt will retry/.test(e)) { if (name && own(files, name)) put(w, 'DownloadRetry', [['AppID', 'app', apps[files[name]]], ['UpdateID', 'update', files[name]]].concat(fault)); }
      else if (id && j.Operation === 'Download') put(w, 'DownloadFailed', [app, update].concat(fault, [['Detail', 'name', name && own(why, name) ? why[name] : null]]));
      else if (id) put(w, 'UpdateError', [app, update, ['Operation', 'word', j.Operation]].concat(fault, [['Detail', 'name', (/^[A-Za-z][A-Za-z ]{0,78}/.exec(e) || [''])[0].trim()]]));
    }
  });
  if (!n) throw new Error('no line in the form of the log');
  return 'records: ' + n + '\nfirst record: ' + first + '\nlast record: ' + last + '\n' + out.join('\n') + '\n';
}

// ----- the collector's own records -----
// Errors of single sign-on in Apple's log ("log show --style ndjson"), counted by error. A message can end in a user's short name
// or hold an address, so no message is kept: only the error's domain and code, and its text when it is one of these. The error a
// message names first counts, unless a later one is documented. From the extension framework (com.apple.extensionkit) only
// messages about Microsoft's extension are taken. A domain in no known form is "(other)". attempts and everyMinutes (the median
// time between attempts) say how often it came: errors within a minute are one attempt, as in the module (Measure-ITRepeat).
var SSO_TEXT = ['no device configuration data to load', 'no device configuration', 'no user device configuration data to load', 'no user configuration data to load',
  'no user configuration for user', 'no login configuration data to load', 'no login configuration for user', 'SSO tokens not found', 'No validated Platform SSO Profiles in configuration changed',
  'Error deserializing device config', 'other version in use', 'invalid team identifier of the extension=com.microsoft.CompanyPortalMac.ssoextension', 'query cancelled', 'Connection invalid'];
var SSO_DOMAIN = /^((com\.apple|com\.microsoft|Microsoft)\.[A-Za-z0-9_.]{1,90}|PlugInKit|(NS|kCF|AS|SO|MSAL|MSID)[A-Za-z]{1,60}|OSStatus)$/;
var SSO_DOCUMENTED = /^(com\.apple\.PlatformSSO -1001|PlugInKit 16|com\.apple\.AppSSO\.AuthorizationError -1000)$/;
function ssoErrors(text, hours) {
  var by = {}, order = [], records = 0, unread = 0, other = 0, finished = null, first = null, last = null;
  text.split(/\r?\n/).forEach(function (line, i) {
    if (!line || (i === 0 && line.charAt(0) !== '{')) return;            // the first line can be cut off by the size limit
    var o, at, found = [], e, one = /Error Domain=([^ ]+) Code=(-?[0-9]{1,12})(?: "([^"]*))?/g, m;
    try { o = JSON.parse(line); } catch (x) { unread++; return; }
    if (o && own(o, 'finished') && !own(o, 'eventMessage')) { finished = o.finished === 1 || o.finished === true; return; }
    at = o && /^([0-9]{4}-[0-9]{2}-[0-9]{2}) ([0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.[0-9]+)?([+-][0-9]{2}):?([0-9]{2})$/.exec(o.timestamp);
    at = at ? new Date(at[1] + 'T' + at[2] + at[3] + ':' + at[4]) : null;
    if (!at || isNaN(at) || typeof o.eventMessage !== 'string') { unread++; return; }
    if (o.messageType !== 'Error' && o.messageType !== 'Fault') return;
    if (o.subsystem !== 'com.apple.AppSSO' && (o.subsystem !== 'com.apple.extensionkit' || o.eventMessage.indexOf('com.microsoft.CompanyPortalMac.ssoextension') < 0)) return;
    records++; at = at.toISOString().slice(0, 19) + 'Z';
    if (!first || at < first) first = at;
    if (!last || at > last) last = at;
    while ((m = one.exec(o.eventMessage))) found.push({ domain: SSO_DOMAIN.test(m[1]) ? m[1] : '(other)', code: Number(m[2]), said: m[3] || '' });
    if (!found.length) { other++; return; }
    m = found.filter(function (x) { return SSO_DOCUMENTED.test(x.domain + ' ' + x.code); })[0] || found[0];
    m.text = SSO_TEXT.filter(function (x) { return m.said.indexOf(x) === 0; }).sort(function (a, b) { return b.length - a.length; })[0] || null;
    e = [o.subsystem, m.domain, m.code, m.text].join('|');
    if (!own(by, e)) { by[e] = { source: o.subsystem, domain: m.domain, code: m.code, text: m.text, count: 0, attempts: [], firstUtc: at, lastUtc: at }; order.push(e); }
    e = by[e]; e.count++;
    m = Date.parse(at) / 60000;                                          // errors within a minute of the last attempt belong to it
    if (!e.attempts.length || m - e.attempts[e.attempts.length - 1] > 1) e.attempts.push(m);
    if (at < e.firstUtc) e.firstUtc = at;
    if (at > e.lastUtc) e.lastUtc = at;
  });
  order.forEach(function (k) {
    var a = by[k].attempts, gaps = a.slice(1).map(function (x, i) { return x - a[i]; }).sort(function (x, y) { return x - y; });
    by[k].attempts = a.length; by[k].everyMinutes = gaps.length ? Math.round(gaps[Math.floor(gaps.length / 2)] * 10) / 10 : null;
  });
  if (!records && finished === null) throw new Error("not the output of log show");
  return '{"schemaVersion":1,"hours":' + (Number(hours) || null) + ',"finished":' + finished + ',"firstUtc":' + JSON.stringify(first) + ',"lastUtc":' + JSON.stringify(last) +
    ',"records":' + records + ',"withoutCode":' + other + ',"unread":' + unread + ',' + lines('errors', order.map(function (k) { return by[k]; })) + '}\n';
}

// ----- associated domains: which sign-in addresses macOS lets Microsoft's single sign-on extension handle -----
// "swcutil show" lists every app of the Mac with the domains it names. Kept are only the records of Company Portal for single
// sign-on (service authsrv), and of a domain only one that Company Portal's own signature names. Of all others only the
// number is kept. Apple doesn't document the form: a value in another form than the one seen is "?".
var SWC_APP = 'UBF8T346G9.com.microsoft.CompanyPortalMac', SWC_DOMAIN = ['login.microsoftonline.com', 'login.microsoft.com', 'sts.windows.net', 'login.partner.microsoftonline.cn',
  'login.chinacloudapi.cn', 'login.microsoftonline.us', 'login.usgovcloudapi.net', 'login-us.microsoftonline.com'];
function associatedDomains(text) {
  var found = [], cur = null, portal = 0, unread = 0, entries = [];
  function form(v, re) { return v == null || v === '' ? null : re.test(v) ? v : '?'; }
  function utc(v) { var m = /^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d) \+0000$/.exec(v || ''); return m ? m[1] + 'T' + m[2] + 'Z' : form(v, /^$/); }
  text.replace(/\x1b\[[0-9;]*[A-Za-z]/g, '').split(/\r?\n/).forEach(function (line) {
    if (/^\s*-{5,}\s*$/.test(line)) { cur = null; return; }
    var m = /^\s*(Service|App ID|Domain|User Approval|Site\/Fmwk Approval|Flags|Last Checked|Next Check|Error|Retries)\s*:\s*(.*?)\s*$/.exec(line);
    if (!m) { if (/\S/.test(line)) unread++; return; }
    if (!cur || own(cur, m[1])) { cur = {}; found.push(cur); }
    cur[m[1]] = m[2];
  });
  found = found.filter(function (r) { return r.Service && r['App ID'] && r.Domain; });
  if (!found.length) throw new Error('not the output of swcutil show');
  found.forEach(function (r) {
    if (r['App ID'] !== SWC_APP) return;
    portal++;
    if (r.Service !== 'authsrv') return;
    var d = r.Domain.toLowerCase();
    entries.push({ domain: SWC_DOMAIN.indexOf(d) < 0 ? '(other)' : d, userApproval: form(r['User Approval'], /^[A-Za-z]{1,24}$/), approval: form(r['Site/Fmwk Approval'], /^[A-Za-z]{1,24}$/),
      lastCheckedUtc: utc(r['Last Checked']), nextCheckUtc: utc(r['Next Check']), error: form(r.Error, /^[A-Za-z][A-Za-z0-9.]{0,63} -?\d{1,6}$/), retries: /^\d{1,6}$/.test(r.Retries || '') ? Number(r.Retries) : null });
  });
  return '{"schemaVersion":1,"records":' + found.length + ',"companyPortal":' + portal + ',"unreadLines":' + unread + ',' + lines('entries', entries) + '}\n';
}

function rows(text) { return text.split('\n').filter(function (l) { return l !== ''; }).map(function (l) { return l.split('\t'); }); }
function nul(s) { return s == null || s === '' ? null : s; }
function pairs(path) { var m = {}; rows(readFile(path)).forEach(function (r) { m[r[0]] = nul(r[1]); }); return m; }
function record(metaPath, itemsPath) {
  var m = pairs(metaPath), ran = m.endpointTest === 'true';
  var items = rows(readFile(itemsPath)).map(function (r, i) { return { number: i + 1, type: r[0], request: r[1], file: nul(r[2]), outcome: r[3], reason: nul(r[4]), seconds: Number(r[5]) || 0 }; });
  return JSON.stringify({ schemaVersion: 1, platform: 'macOS', mode: 'Local', draft: true, runBy: m.runBy, account: 'Root', elevated: true, collectorVersion: m.collectorVersion, listDate: m.listDate,
    startedUtc: m.startedUtc, finishedUtc: m.finishedUtc, timeZoneId: m.timeZoneId, utcOffset: m.utcOffset, macOS: { version: m.osVersion, build: m.osBuild }, consoleUser: nul(m.consoleUser),
    options: { endpointTest: ran, appleLogHours: Number(m.appleLogHours) || 0 }, endpointTest: { ran: ran, reason: ran ? null : 'Turned off for this run.' }, items: items }, null, 2) + '\n';
}
// curl's exit codes that name the step that failed.
var STEP = { 5: 'Dns', 6: 'Dns', 7: 'Tcp', 35: 'Tls', 51: 'Tls', 53: 'Tls', 54: 'Tls', 58: 'Tls', 59: 'Tls', 60: 'Tls', 66: 'Tls', 77: 'Tls', 80: 'Tls', 83: 'Tls', 90: 'Tls', 91: 'Tls', 98: 'Tls' };
// The results in the module's own format (docs/COLLECTOR.md, "The results file"). One line for each address: number, service,
// purpose, protocol, host, port, pattern, reason not tested, exit code, status, address, four times in seconds, message,
// issuer, subject, expiry, protocol of the secure connection, and the status when it was asked again without the check of the
// certificate (only after exit code 60).
// Apple's own hosts with a certificate of Apple's own root: curl does not trust it, the software that uses the host does. Such a
// host was reached. A certificate of anyone else stays a failure, and its issuer says whose it is.
function appleRoot(host, issuer) { return /(^|\.)apple\.com$/i.test(host || '') && /(^|[;,]) *O=Apple Inc\.? *([;,]|$)/.test(issuer || ''); }
function network(metaPath, linesPath) {
  var m = pairs(metaPath), ids = {};
  function ms(a, b) { var x = Math.round((Number(a) - Number(b || 0)) * 1000); return isFinite(x) && x > 0 ? x : 0; }
  var list = rows(readFile(linesPath)).sort(function (a, b) { return a[0] - b[0]; }).map(function (r) {
    var proto = r[3], id = ((nul(r[4]) || r[6]) + ':' + r[5] + '/' + proto).toLowerCase(), code = Number(r[8]), err = nul(r[15]);
    ids[id] = (ids[id] || 0) + 1; if (ids[id] > 1) id += '#' + ids[id];
    var o = { id: id, service: r[1], purpose: r[2], host: nul(r[4]), port: Number(r[5]), protocol: proto, pattern: nul(r[6]), outcome: null, failedStep: null, reason: null, dns: null, tcp: null, tls: null, http: null };
    if (nul(r[7])) { o.outcome = 'NotTested'; o.reason = r[7]; return o; }
    if (nul(r[8]) == null || !isFinite(code)) { o.outcome = 'NotTested'; o.reason = 'The test of this address gave no result.'; return o; }
    var own60 = code === 60 && proto === 'https' && Number(r[20]) > 0 && appleRoot(r[4], nul(r[16]));
    if (own60) { code = 0; r[9] = r[20]; }
    var via = nul(m.proxyServer), step = null, dns = Number(r[11]), tcp = Number(r[12]), tls = Number(r[13]);
    if (code !== 0) {
      if (proto === 'udp') step = 'Udp';
      else if (proto === 'tcp') step = nul(r[10]) ? 'Tcp' : 'Dns';
      else step = own(STEP, code) ? STEP[code] : !(dns > 0) && !via ? 'Dns' : !(tcp > 0) ? 'Tcp' : proto === 'https' && !(tls > 0) ? 'Tls' : 'Http';
      if (step === 'Dns' && via) step = 'Tcp';
      if (step === 'Tls' && proto !== 'https') step = 'Http';
      err = err || 'Exit code ' + code + '.';
    }
    o.outcome = step ? 'Failed' : 'Success'; o.failedStep = step; o.reason = step ? err : null;
    var order = proto === 'https' ? ['Dns', 'Tcp', 'Tls', 'Http'] : proto === 'http' ? ['Dns', 'Tcp', 'Http'] : proto === 'tcp' ? ['Dns', 'Tcp'] : ['Dns', 'Udp'], at = step ? order.indexOf(step) : order.length;
    order.forEach(function (s, i) {
      if (i > at) return;
      var ok = i < at, e = ok ? null : err;
      if (s === 'Dns') o.dns = via && proto !== 'udp' ? { ok: false, addresses: [], ms: 0, error: 'The proxy looks the name up.' } : { ok: ok, addresses: ok && nul(r[10]) ? [r[10]] : [], ms: ms(dns), error: e };
      if (s === 'Tcp') o.tcp = { ok: ok, address: ok ? nul(r[10]) : null, viaProxy: via, ms: ms(tcp, dns), error: e };
      if (s === 'Tls') o.tls = { ok: ok, protocol: nul(r[19]), subject: nul(r[17]), issuer: nul(r[16]), notAfter: nul(r[18]), policyErrors: own60 ? ['RemoteCertificateChainErrors'] : [], ms: ms(tls, tcp), error: e };
      if (s === 'Http') o.http = { ok: ok, status: Number(r[9]) || null, ms: ms(r[14], Math.max(tls || 0, tcp || 0)), error: e };
      if (s === 'Udp') o.udp = { ok: ok, address: nul(r[10]), ms: ms(r[14]), error: e };
    });
    return o;
  });
  return JSON.stringify({ capturedUtc: m.capturedUtc, trigger: 'Local', platform: 'macOS', ranAs: { account: 'Root', elevated: true, collectorVersion: m.collectorVersion }, listDate: m.listDate, durationMs: Number(m.durationMs) || 0,
    proxy: { mode: m.proxyMode, server: nul(m.proxyServer), error: nul(m.proxyNote) }, results: list }, null, 2) + '\n';
}

function run(argv) {
  var mode = argv[0], out;
  if (mode === 'selftest') out = profiles('<plist><dict><key>PayloadType</key><string>com.apple.wifi.managed</string><key>SSID_STR</key><string>a</string><key>Password</key><string>b</string></dict></plist>').indexOf('"b"') < 0 && readStdin() === 'in' ? 'ok' : 'bad';
  else if (mode === 'profiles') out = profiles(readStdin());
  else if (mode === 'fields') out = fields(readStdin());
  else if (mode === 'json') out = json(readStdin());
  else if (mode === 'history') out = history(readStdin());
  else if (mode === 'update-journal') out = updateJournal(readStdin());
  else if (mode === 'update-preferences') out = updatePreferences(readStdin());
  else if (mode === 'update-declarations') out = updateDeclarations(readStdin());
  else if (mode === 'autoupdate') out = autoupdate(readStdin());
  else if (mode === 'sso-errors') out = ssoErrors(readStdin(), 168);
  else if (mode === 'associated-domains') out = associatedDomains(readStdin());
  else if (mode === 'record') out = record(argv[1], argv[2]);
  else if (mode === 'network') out = network(argv[1], argv[2]);
  else throw new Error('unknown mode');
  return out.replace(/\n$/, '');
}
EOF_FILTER

filter() { osascript -l JavaScript "$FILTER" "$@"; }
FILTER_OK=0
[ "$(printf 'in' | filter selftest 2>/dev/null)" = 'ok' ] && FILTER_OK=1

# ---------- running one item ----------
# The recovery key pattern is taken out of every text, and passwords and query strings out of addresses.
clean() { LC_ALL=C sed -E -e 's/[A-Z0-9]{4}(-[A-Z0-9]{4}){5}/(recovery key removed)/g' -e 's#(://)[^/@[:space:]]*@#\1#g' -e 's#(https?://[^?[:space:]"]*)\?[^[:space:]"]*#\1#g'; }
cleaned() { "$@" | clean; return "${PIPESTATUS[0]}"; }
filtered() { local mode="$1" st; shift; "$@" | filter "$mode"; st=("${PIPESTATUS[@]}"); [ "${st[1]}" -eq 0 ] || return 90; return "${st[0]}"; }
one_line() { LC_ALL=C tr '\t\r\n' '   ' | LC_ALL=C cut -c1-300 | LC_ALL=C sed -e 's/ *$//'; }
note() { # type, request, file, outcome, reason, seconds
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$(printf '%s' "$5" | clean | one_line)" "${6:-0}" >> "$ITEMS"
}
has_text() { LC_ALL=C grep -q '[^[:space:]]' "$1" 2>/dev/null; }      # an empty line is no output
# "Operation not permitted" to root is macOS's privacy protection, not a missing right of the account.
blocked() { printf "macOS didn't allow it: the app that runs this script needs Full Disk Access (System Settings > Privacy & Security). By hand, that app is Terminal."; }
limited() { # seconds, output file, error file, command...
  local secs="$1" out="$2" err="$3" ticks=0 code; shift 3
  "$@" > "$out" 2> "$err" < /dev/null &
  RUNNING=$!
  while kill -0 "$RUNNING" 2>/dev/null; do
    if [ "$ticks" -ge $((secs * 5)) ]; then
      kill -TERM -- "-$RUNNING" 2>/dev/null; sleep 1; kill -KILL -- "-$RUNNING" 2>/dev/null; wait "$RUNNING" 2>/dev/null
      RUNNING=''; return 124
    fi
    sleep 0.2; ticks=$((ticks + 1))
  done
  wait "$RUNNING" 2>/dev/null; code=$?; RUNNING=''
  return "$code"
}
item() { # type, file, seconds, how (raw or a mode of the filter), request in words, command...
  local type="$1" file="$2" secs="$3" how="$4" request="$5" code begin took why; shift 5
  begin=$SECONDS
  if [ "$how" != raw ] && [ "$FILTER_OK" -ne 1 ]; then note "$type" "$request" '' Failed "The filter couldn't run, so nothing was saved."; return; fi
  if [ "$how" = raw ]; then limited "$secs" "$PKG/$file" "$WORK/err" cleaned "$@"; else limited "$secs" "$PKG/$file" "$WORK/err" filtered "$how" "$@"; fi
  code=$?; took=$((SECONDS - begin)); why="$(head -n 3 "$WORK/err" | one_line)"
  if [ "$code" -eq 124 ]; then discard "package/$file"; note "$type" "$request" '' TimedOut "Stopped after $secs seconds." "$took"
  elif [ "$code" -eq 90 ] && [ "$how" != raw ]; then discard "package/$file"; note "$type" "$request" '' Failed "The filter didn't recognise the output, so nothing was saved. $why" "$took"
  elif [ "$code" -eq 127 ]; then discard "package/$file"; note "$type" "$request" '' NotFound "The command isn't on this Mac." "$took"
  elif ! has_text "$PKG/$file"; then discard "package/$file"; note "$type" "$request" '' Failed "No output. Exit code $code. $why" "$took"
  elif [ "$code" -ne 0 ]; then note "$type" "$request" "$file" Collected "Exit code $code. $why" "$took"
  else note "$type" "$request" "$file" Collected '' "$took"; fi
}

# ---------- who is signed in ----------
CONSOLE_USER="$(stat -f '%Su' /dev/console 2>/dev/null)"
CONSOLE_UID=''; CONSOLE_HOME=''
case "$CONSOLE_USER" in
  ''|root|loginwindow|_mbsetupuser) CONSOLE_USER='' ;;
  *) CONSOLE_UID="$(id -u "$CONSOLE_USER" 2>/dev/null)"
     CONSOLE_HOME="$(dscl . -read "/Users/$CONSOLE_USER" NFSHomeDirectory 2>/dev/null | sed -n 's/^NFSHomeDirectory: //p')"
     [ -n "$CONSOLE_UID" ] || CONSOLE_USER='' ;;
esac
# What belongs to the user is read as that user, never as root: a link in a home folder can't lead to a file only root may read.
as_user() { launchctl asuser "$CONSOLE_UID" sudo -n -H -u "$CONSOLE_USER" -- "$@"; }
as_root() { "$@"; }
user_item() { # type, file, seconds, how, request, command...
  if [ -z "$CONSOLE_USER" ]; then note "$1" "$5" '' Skipped 'Nobody was signed in.'; return; fi
  local type="$1" file="$2" secs="$3" how="$4" request="$5"; shift 5
  item "$type" "$file" "$secs" "$how" "$request" as_user "$@"
}

say "IntuneTroubleshooter collector for macOS $COLLECTOR_VERSION (draft). It reads this Mac and changes nothing."
say 'Device, enrollment and profiles...'

# ---------- device ----------
item Command commands/sw_vers.txt 20 raw 'sw_vers' sw_vers
item Command commands/hardware.json 60 json 'system_profiler: hardware and software' system_profiler -json SPHardwareDataType SPSoftwareDataType
item Command commands/network.json 60 json 'system_profiler: network' system_profiler -json SPNetworkDataType
show_time() {
  local f; printf 'local: '; date '+%Y-%m-%d %H:%M:%S %z %Z'; printf 'utc: '; date -u '+%Y-%m-%d %H:%M:%S'; printf 'zone: '; readlink /etc/localtime
  # Whether the agent writes local time or UTC: the last line of the newest log beside the time that file was changed.
  f="$(find /Library/Logs/Microsoft/Intune -type f -name 'IntuneMDMDaemon*.log' -exec stat -f '%m %N' {} + 2>/dev/null | sort -rn | head -n 1 | cut -d' ' -f2-)"
  if [ -n "$f" ]; then printf 'newest agent log, changed (utc): '; TZ=UTC stat -f '%Sm' -t '%Y-%m-%d %H:%M:%S' "$f"; printf 'newest agent log, last line starts: '; tail -n 1 "$f" | cut -c1-23; fi
}
item Command commands/time.txt 20 raw 'Time, time zone and the time in the agent log' show_time
show_users() {
  printf 'signed in now: %s\n' "${CONSOLE_USER:-nobody}"
  printf 'last user at the sign-in window: '; defaults read /Library/Preferences/com.apple.loginwindow lastUserName 2>&1
  last -n 20
}
item Command commands/sign-ins.txt 20 raw 'Who is and was signed in' show_users

# ---------- enrollment, profiles ----------
item Command commands/profiles-status.txt 30 raw 'profiles status -type enrollment' profiles status -type enrollment
item Command commands/bootstrap-token.txt 30 raw 'profiles status -type bootstraptoken' profiles status -type bootstraptoken
item Command commands/enrollment-settings.txt 30 fields 'profiles show -type enrollment -cached' profiles show -type enrollment -cached
# The files macOS marks its enrollment settings with: their names and dates only, never what is in them.
show_markers() {
  local f name found=''
  for f in /var/db/ConfigurationProfiles/Settings/.cloudConfig*; do
    [ -e "$f" ] || continue
    name="${f##*/}"; case "$name" in *[!A-Za-z0-9._-]*) continue ;; esac
    found=1; printf '%s\t%s\n' "$(TZ=UTC stat -f '%Sm' -t '%Y-%m-%d %H:%M:%S' "$f" 2>&1 | one_line)" "$name"
  done
  [ -n "$found" ] || echo 'none found'
}
item Command commands/enrollment-markers.txt 20 raw 'Enrollment markers of macOS' show_markers
item Profiles commands/profiles.json 90 profiles 'profiles show -all' profiles show -all -output stdout-xml
show_setup() {
  printf 'setup finished (utc): '; TZ=UTC stat -f '%Sm' -t '%Y-%m-%d %H:%M:%S' /var/db/.AppleSetupDone 2>&1
  printf '\n/Library/Logs\n'; ls -l /Library/Logs; printf '\n/var/log\n'; ls -l /var/log
}
item Command commands/setup.txt 20 raw 'What Setup Assistant left behind' show_setup
# What was installed since the Mac was new: macOS keeps this list for good, while the logs go back weeks at most.
INSTALL_HISTORY='/Library/Receipts/InstallHistory.plist'
if [ -f "$INSTALL_HISTORY" ]; then item File commands/install-history.json 60 history "$INSTALL_HISTORY" plutil -convert xml1 -o - "$INSTALL_HISTORY"
else note File "$INSTALL_HISTORY" '' NotFound "This Mac has no $INSTALL_HISTORY."; fi

# ---------- Platform SSO, once as root and once as the user, to see which one shows what ----------
item Command commands/platform-sso-root.txt 45 fields 'app-sso platform -s, as root' app-sso platform -s
user_item Command commands/platform-sso-user.txt 45 fields 'app-sso platform -s, as the signed-in user' app-sso platform -s
item Command commands/associated-domains.json 30 associated-domains 'swcutil show' swcutil show

# ---------- FileVault. Only commands that read: none that makes, changes or shows a recovery key ----------
item Command commands/filevault-status.txt 30 raw 'fdesetup status' fdesetup status
item Command commands/filevault-deferral.txt 30 raw 'fdesetup showdeferralinfo' fdesetup showdeferralinfo
item Command commands/filevault-has-key.txt 30 raw 'fdesetup haspersonalrecoverykey' fdesetup haspersonalrecoverykey
item Command commands/filevault-users.txt 30 raw 'fdesetup list -extended' fdesetup list -extended
# Whether the signed-in user has a secure token, which an account needs to turn FileVault on. The list below asks it for administrators only.
show_user_token() { printf 'name: %s\n' "$CONSOLE_USER"; printf 'secure token: '; sysadminctl -secureTokenStatus "$CONSOLE_USER" 2>&1 < /dev/null | one_line; printf '\n'; }
if [ -n "$CONSOLE_USER" ]; then item Command commands/filevault-user-token.txt 30 raw 'Secure token of the signed-in user' show_user_token
else note Command 'Secure token of the signed-in user' '' Skipped 'Nobody was signed in.'; fi

# ---------- local administrators ----------
show_admins() {
  local n
  printf 'nested groups: '; dscl . -read /Groups/admin NestedGroups 2>&1 | one_line; printf '\n'
  dscl . -read /Groups/admin GroupMembership 2>/dev/null | sed -e 's/^GroupMembership: *//' | tr ' ' '\n' | while IFS= read -r n; do
    [ -n "$n" ] || continue
    printf 'name: %s\n' "$n"
    printf '  uid: '; dscl . -read "/Users/$n" UniqueID 2>&1 | sed -e 's/^UniqueID: *//' | one_line; printf '\n'
    printf '  created: '; dscl . -readpl "/Users/$n" accountPolicyData creationTime 2>&1 | sed -e 's/^creationTime: *//' | one_line; printf '\n'
    printf '  hidden: '; dscl . -read "/Users/$n" IsHidden 2>&1 | one_line; printf '\n'
    # The rest of this attribute can hold account names, so only whether the word is there is written.
    printf '  marked as disabled: '; if dscl . -read "/Users/$n" AuthenticationAuthority 2>/dev/null | grep -q DisabledUser; then echo yes; else echo no; fi
    printf '  secure token: '; sysadminctl -secureTokenStatus "$n" 2>&1 < /dev/null | one_line; printf '\n'
  done
}
item Command commands/administrators.txt 60 raw 'Members of the group admin' show_admins

# ---------- protection, certificates, updates ----------
show_protection() {
  csrutil status 2>&1; spctl --status 2>&1; /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>&1; systemextensionsctl list 2>&1
}
item Command commands/protection.txt 45 raw 'System Integrity Protection, Gatekeeper, firewall, system extensions' show_protection
# Issuer and dates only: a subject can hold the name of a person or a device.
show_certificates() {
  local line pem='' n=0
  security find-certificate -a -p /Library/Keychains/System.keychain | while IFS= read -r line; do
    pem="$pem$line
"
    case "$line" in *'END CERTIFICATE'*) n=$((n + 1)); [ "$n" -gt 100 ] && break
      printf 'certificate %s\n' "$n"; printf '%s' "$pem" | openssl x509 -noout -issuer -startdate -enddate 2>&1; pem='' ;; esac
  done
}
item Command commands/certificates.txt 60 raw 'Certificates in the System keychain: issuer and dates' show_certificates
item Command commands/update-history.txt 60 raw 'softwareupdate --history' softwareupdate --history
# What macOS keeps about its own updates. Apple documents none of these files; seen on a Mac with macOS 27.2.1.
update_file() { # file in the package, mode of the filter, file on the Mac
  if [ -f "$3" ]; then item File "$1" 30 "$2" "$3" plutil -convert xml1 -o - "$3"; else note File "$3" '' NotFound "This Mac has no $3."; fi
}
update_file commands/update-journal.json update-journal /private/var/db/softwareupdate/journal.plist
update_file commands/software-update.json update-preferences /Library/Preferences/com.apple.SoftwareUpdate.plist
update_file commands/update-declarations.json update-declarations /private/var/db/softwareupdate/SoftwareUpdateDDMStatePersistence.plist

# ---------- apps ----------
show_apps() {
  local a p key
  printf 'app\tidentifier\tversion\tbuild\tchanged (utc)\tfrom the App Store\n'
  for a in /Applications/*.app /Applications/Utilities/*.app '/Library/Intune/Microsoft Intune Agent.app' '/Library/Application Support/Microsoft/MAU2.0/Microsoft AutoUpdate.app'; do
    p="$a/Contents/Info.plist"; [ -f "$p" ] || continue
    printf '%s' "$a"
    for key in CFBundleIdentifier CFBundleShortVersionString CFBundleVersion; do printf '\t%s' "$(plutil -extract "$key" raw -o - "$p" 2>/dev/null | one_line)"; done
    printf '\t%s' "$(TZ=UTC stat -f '%Sm' -t '%Y-%m-%d %H:%M:%S' "$a")"
    if [ -f "$a/Contents/_MASReceipt/receipt" ]; then printf '\tyes\n'; else printf '\tno\n'; fi
  done
}
item Command commands/apps.txt 90 raw 'Apps in /Applications: identifier and version' show_apps
show_receipts() {
  local id n=0
  pkgutil --pkgs | grep -v '^com\.apple\.' | while IFS= read -r id; do
    n=$((n + 1)); [ "$n" -gt 200 ] && { echo '(more than 200 receipts: the rest is left out)'; break; }
    pkgutil --pkg-info "$id" | sed -n -E 's/^(package-id|version|install-time): */\1=/p' | tr '\n' ' '; echo
  done
}
item Command commands/receipts.txt 90 raw 'Installer receipts that are not from Apple' show_receipts
show_agent() {
  ls -l /Library/Intune 2>&1
  printf '\nprocesses\n'; ps -axo pid,user,lstart,comm | grep -E 'PID|Intune|Company Portal|mdmclient|AppSSO' | grep -v grep
}
item Command commands/agent.txt 30 raw 'The Microsoft Intune agent: files and processes' show_agent

# ---------- logs ----------
say 'Logs...'
copy_logs() { # who (as_root or as_user), request, folder, name in the package, pattern
  local who="$1" request="$2" from="$3" to="$4" pattern="$5" left="$LOG_BUDGET_KB" n=0 out=0 found size f base why more=''
  if [ "$who" = as_user ] && [ -z "$CONSOLE_USER" ]; then note Logs "$request" '' Skipped 'Nobody was signed in.'; return; fi
  "$who" find "$from" -type f -name "$pattern" -exec stat -f '%m %z %N' {} + > "$WORK/list" 2> "$WORK/err" < /dev/null
  sort -rn "$WORK/list" > "$WORK/sorted"
  found="$(wc -l < "$WORK/sorted" | tr -d ' ')"; why="$(head -n 1 "$WORK/err" | one_line)"
  if [ "$found" -eq 0 ]; then
    case "$why" in
      *'No such file'*) note Logs "$request" '' NotFound "The folder isn't on this Mac." ;;
      '') note Logs "$request" '' NotFound 'The folder holds no such log.' ;;
      *'Operation not permitted'*) note Logs "$request" '' Failed "$(blocked)" ;;
      *) note Logs "$request" '' Failed "$why" ;;
    esac
    return
  fi
  mkdir -p "$PKG/logs/$to"
  while IFS=' ' read -r _ size f; do
    if [ "$left" -le 0 ] || [ "$n" -ge 40 ]; then out=$((out + 1)); continue; fi
    size=$((size / 1024 + 1)); base="$(basename "$f" | LC_ALL=C tr -c 'A-Za-z0-9._\n -' '_')"
    [ -e "$PKG/logs/$to/$base" ] && base="$n-$base"
    "$who" tail -c "$((left * 1024))" "$f" 2>> "$WORK/err" < /dev/null | clean > "$PKG/logs/$to/$base"
    if [ -s "$PKG/logs/$to/$base" ]; then n=$((n + 1)); left=$((left - size)); else discard "package/logs/$to/$base"; fi
  done < "$WORK/sorted"
  [ "$out" -gt 0 ] && more=" $out older left out over the limit."
  why="$(head -n 1 "$WORK/err" | one_line)"
  case "$why" in *'Operation not permitted'*) why="$(blocked)" ;; esac
  if [ "$n" -eq 0 ]; then note Logs "$request" '' Failed "None of $found files could be read. $why"
  else note Logs "$request" "logs/$to" Collected "$n of $found files.$more"; fi
}
copy_logs as_root 'Agent log for the Mac' /Library/Logs/Microsoft/Intune agent '*.log'
copy_logs as_user 'Agent log for the user' "$CONSOLE_HOME/Library/Logs/Microsoft/Intune" agent-user '*.log'
# Company Portal's own log. It records what Company Portal finds each time it opens: whether the Mac is registered with
# Microsoft Entra ID, the Platform SSO registration status and whether a Platform SSO policy is assigned to the user. The
# folder is as seen on a Mac (28 December 2026); Microsoft documents only Help > Save diagnostic report, not the folder.
copy_logs as_user 'Company Portal log' "$CONSOLE_HOME/Library/Logs/Company Portal" company-portal '*.log'
copy_logs as_user 'Single sign-on extension log' "$CONSOLE_HOME/Library/Containers/com.microsoft.CompanyPortalMac.ssoextension/Data/Library/Caches/Logs/Microsoft/SSOExtension" sso-extension '*'
item File logs/install.log 30 raw '/var/log/install.log, its last 5 MB' tail -c 5242880 /var/log/install.log
# The lines of install.log about updates of macOS, from the older log that macOS keeps packed too: they reach back weeks,
# where the last 5 MB can be some days. Only the forms listed here are taken. The name of the Mac, the keys, addresses and
# company name of a declaration, and the details of an error are left out. macOS writes many of the lines again at every
# look for updates: one is taken once, until macOS starts or installs.
show_update_log() {
  local when='^20[0-9]{2}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}[+-][0-9]{2,4} ([^ ]+ )?' who='(softwareupdated|SoftwareUpdateSubscriber|Software Update|SoftwareUpdateSettingsExtension)\[[0-9]+\]: ' what f
  what='(softwareupdated: Starting with build |Previous System Version : |SUOSUDDMController: Scheduling update with declaration: |.*Failed to add declaration: |.*: Found product with requested PMV \(|.*<SUOSU[A-Za-z]*Product: MSU_UPDATE_[^ >]*>.* is already (downloaded|prepared)|.*Set install date for <|[[:space:]]*(minor|major)PrimaryDescriptor: SUMacControllerDescriptor|SUOSUMobileSoftwareUpdateController: Download(ed\? 1|ed\? 0, Downloading\? 1| finished: )|SUOSUPostLogoutInstallOperation: (Applying|Applied|Rebooting)|.*Enforced date time install )'
  { for f in $(ls -tr /var/log/install.log.*.gz 2>/dev/null); do gzip -dc "$f" 2>/dev/null; done; cat /var/log/install.log; } |
    LC_ALL=C grep -a -F -e SUOSU -e SUMacControllerDescriptor -e 'Starting with build' -e 'Previous System Version' | LC_ALL=C grep -a -E "$when$who$what" |
    LC_ALL=C sed -E -e 's/^([^ ]+ [^ ]+) ([^ ]+ )?((softwareupdated|SoftwareUpdateSubscriber|Software Update|SoftwareUpdateSettingsExtension)\[)/\1 \3/' \
      -e 's/DeclarationKey:[^|]*\|/DeclarationKey:(left out)|/g' -e 's/DetailsURL:[^|]*\|/DetailsURL:(left out)|/g' -e 's/companyName:[^|]*\|/companyName:(left out)|/g' -e 's/UUID:[^ ]* /UUID:(left out) /' \
      -e 's/ UserInfo=.*$//' -e 's/>\(Title:.*$/>/' | LC_ALL=C cut -c1-700 |
    LC_ALL=C awk '{ text = $0; sub(/^[^ ]+ [^ ]+ /, "", text); sub(/\[[0-9]+\]: /, ": ", text) }
      match(text, /MSU_UPDATE_[^ >]*/) { product = substr(text, RSTART, RLENGTH) }
      text ~ /Starting with build|Applying MSU update|Scheduling update with declaration|Failed to add declaration/ { split("", seen); print; next }
      { key = product " " text }
      text ~ /Downloading\? 1/ { key = product " downloading" }
      !(key in seen) { seen[key] = 1; print }' | tail -c 5242880
}
if [ -f /var/log/install.log ]; then item File logs/software-update.log 90 raw '/var/log/install.log, the lines about updates of macOS' show_update_log
else note File '/var/log/install.log, the lines about updates of macOS' '' NotFound 'This Mac has no /var/log/install.log.'; fi
# Microsoft AutoUpdate's log: the updates of Word, Excel, Outlook and the other Microsoft apps it looks after. Microsoft doesn't
# document its lines; seen with AutoUpdate 4.86 and 4.87. The filter takes only the records the module reads.
MAU_LOG='/Library/Logs/Microsoft/autoupdate.log'
if [ -f "$MAU_LOG" ]; then item File logs/autoupdate.log 60 autoupdate "$MAU_LOG, the records about updates" tail -c 10485760 "$MAU_LOG"
else note File "$MAU_LOG, the records about updates" '' NotFound "This Mac has no $MAU_LOG."; fi
# Errors of single sign-on in Apple's log, the last 7 days. Collected always, unlike Apple's log itself further down: the filter
# keeps no message, only the domain and code of each error, how often it came, and when first and last. Of a very long
# list the newest 20 MB are read. On a Mac without Platform SSO macOS logs hundreds of them, which is normal.
sso_errors() { log show --last 7d --style ndjson --predicate '(subsystem == "com.apple.AppSSO" OR subsystem == "com.apple.extensionkit") AND (messageType == error OR messageType == fault)' | tail -c 20971520; return "${PIPESTATUS[0]}"; }
item AppleLog logs/sso-errors.json 180 sso-errors "Single sign-on errors in Apple's log, 7 days" sso_errors
# macOS's own log of the commands the MDM server sends: each profile by name, and what the Mac answered. Apple doesn't
# document it; seen on a Mac with macOS 27.0.1 to 27.2.1. Only the lines about profiles, apps and the end of setup are
# taken. A user's short name is replaced. Its times are local and have no year, so the time of the last change goes with it.
# Of the check-ins with the MDM server, these lines are taken: the start, a push message, each reply (or that there was
# none) and the network error. The server's address, the push topic, the command IDs and the details of an error are cut off.
MDM_LOG='/Library/Logs/MCXTools.log'
show_mdm_log() {
  local about='(InstallProfile|RemoveProfile|InstallApplication|InstallEnterpriseApplication|DeviceConfigured)'
  local line='^[A-Z][a-z]{2} [ 0-9][0-9] [0-9:]{8} '
  local id='[0-9A-Fa-f-]{36}' what='[A-Za-z]+(\([A-Za-z]+\))?' error='Error Domain=[A-Za-z0-9._]+ Code=-?[0-9]+ "[^"]*"'
  local checkin="APS: Received push message|Sending HTTP request \\([A-Z]+\\) \\[[A-Za-z]+(:$id)?\\]|<<<<< Received [^[]*\\[$what(:$id)?\\]|\\[CE\\] Sending '$what(:$id)?' request to server ==> $error"
  printf 'file changed (utc): '; TZ=UTC stat -f '%Sm' -t '%Y-%m-%d %H:%M:%S' "$MDM_LOG"
  printf 'first record: '; LC_ALL=C grep -a -m 1 -E "$line" "$MDM_LOG" | cut -c1-15
  printf 'last record: '; tail -c 65536 "$MDM_LOG" | LC_ALL=C grep -a -E "$line" | tail -n 1 | cut -c1-15
  LC_ALL=C grep -a -E "$line.*(Processing server request: $about |=== CPF_InstallProfile === |\\[ErrorChain\\.[0-9]+\\] \\($about\\)|Sending HTTP request \\([A-Z]+\\) \\[[A-Za-z]+\\($about\\)|$checkin)" "$MDM_LOG" |
    LC_ALL=C sed -E -e 's/ \(user: [^<)][^)]*\)/ (user: <User>)/' \
      -e 's/(APS: Received push message).*/\1/' \
      -e "s/(\\[CE\\] Sending '$what)(:$id)?(' request to server ==> $error).*/\\1\\4/" -e '/\[CE\] Sending /s/“[^”]*”/<Server>/g' \
      -e "/<<<<< Received |Sending HTTP request \\([A-Z]+\\) \\[[A-Za-z]+:/s/:$id\\]/]/" | tail -c 5242880
}
if [ -f "$MDM_LOG" ]; then item File logs/mdm-commands.log 45 raw "$MDM_LOG, the lines about profiles and apps" show_mdm_log
else note File "$MDM_LOG" '' NotFound "This Mac has no $MDM_LOG."; fi
if [ "$APPLE_LOG_HOURS" -gt 0 ]; then
  say "Apple's log, the last $APPLE_LOG_HOURS hours. This can take some minutes..."
  apple_log() { log show --last "${APPLE_LOG_HOURS}h" --info --style ndjson --predicate 'subsystem == "com.apple.ManagedClient" OR subsystem == "com.apple.AppSSO"' | head -c "$((APPLE_LOG_KB * 1024))"; }
  item AppleLog logs/apple-log.ndjson 600 raw "Apple's log for device management and single sign-on, $APPLE_LOG_HOURS hours" apple_log
else
  note AppleLog "Apple's log for device management and single sign-on" '' Skipped 'Not asked for. It can hold names and addresses, so it is only collected with --apple-log.'
fi

# ---------- endpoint test ----------
# service|purpose|protocol|host|port|path|pattern. Microsoft's addresses: learn.microsoft.com/intune/fundamentals/endpoints and
# the Platform SSO troubleshooting page. Apple's: support.apple.com/101555 (published 16 December 2026).
# Apple lists push, device attestation and the pictures of the App Store as *.push.apple.com, *.appattest.apple.com and
# *.mzstatic.com only: the hosts tested for them exist, but are not documented ones. Left out: what Apple lists for macOS
# Recovery, for a device attached to this Mac, and for iCloud, Siri and content caching.
# The service of a line decides what a failure means (Data/Facts/NetworkMac.json): "Microsoft" and "AppleSetup" are apart from
# the services they belong to, because a finding is made for a service of which no address was reached.
endpoints() { cat <<'EOF_ENDPOINTS'
Entra|Sign-in|https|login.microsoftonline.com|443|/|
Entra|Sign-in|https|login.microsoft.com|443|/|
Entra|Tokens|https|sts.windows.net|443|/|
Entra|Device registration|https|enterpriseregistration.windows.net|443|/|
Entra|Device registration|https|certauth.enterpriseregistration.windows.net|443|/|
Intune|Intune service|https|manage.microsoft.com|443|/|
Intune|Enrollment|https|enterpriseenrollment.manage.microsoft.com|443|/|
Intune|Apps and scripts, North America|https|macsidecar.manage.microsoft.com|443|/|
Intune|Apps and scripts, Europe|https|macsidecareu.manage.microsoft.com|443|/|
Intune|Apps and scripts, Asia Pacific|https|macsidecarap.manage.microsoft.com|443|/|
Microsoft|Feature settings, also for single sign-on|https|config.edge.skype.com|443|/|
Microsoft|Feature settings|https|ecs.office.com|443|/|
AppleEnrollment|Device activation|https|albert.apple.com|443|/|
AppleEnrollment|Device enrollment|https|deviceenrollment.apple.com|443|/|
AppleEnrollment|Device enrollment|https|deviceservices-external.apple.com|443|/|
AppleEnrollment|Enrollment profiles|https|iprofiles.apple.com|443|/|
AppleEnrollment|Device enrollment|https|mdmenrollment.apple.com|443|/|
AppleEnrollment|Push certificate requests|https|identity.apple.com|443|/|
AppleEnrollment|Account-driven enrollment|https|axm-servicediscovery.apple.com|443|/|
AppleEnrollment|Device attestation|https|register.appattest.apple.com|443|/|*.appattest.apple.com
AppleSetup|Internet check|http|captive.apple.com|80|/|
AppleSetup|Device setup|https|static.ips.apple.com|443|/|
AppleSetup|Device setup|https|tbsc.apple.com|443|/|
AppleSetup|Device setup|https|humb.apple.com|443|/|
AppleSetup|Device setup and updates|https|xp.apple.com|443|/|
AppleUpdate|Update catalogue for managed devices|https|gdmf.apple.com|443|/|
AppleUpdate|Update catalogue|https|mesu.apple.com|443|/|
AppleUpdate|macOS updates|https|swscan.apple.com|443|/|
AppleUpdate|macOS updates|https|swcdn.apple.com|443|/|
AppleUpdate|macOS updates|https|swdist.apple.com|443|/|
AppleUpdate|macOS updates|https|swdownload.apple.com|443|/|
AppleUpdate|macOS updates|https|gs.apple.com|443|/|
AppleUpdate|macOS updates|https|gg.apple.com|443|/|
AppleUpdate|macOS updates|https|ig.apple.com|443|/|
AppleUpdate|macOS updates|https|skl.apple.com|443|/|
AppleUpdate|Update downloads|https|updates.cdn-apple.com|443|/|
AppleUpdate|Update downloads|http|updates-http.cdn-apple.com|80|/|
AppleUpdate|Additional components, catalogue|https|gdmf-ados.apple.com|443|/|
AppleUpdate|Additional components|https|gsra.apple.com|443|/|
AppleUpdate|Rosetta 2 updates|https|configuration.apple.com|443|/|
AppleApps|Single sign-on extension|https|app-site-association.cdn-apple.com|443|/|
AppleApps|Single sign-on extension|https|app-site-association.networking.apple|443|/|
AppleApps|App Store|https|itunes.apple.com|443|/|
AppleApps|Volume-purchased apps|https|vpp.itunes.apple.com|443|/|
AppleApps|App Store|https|is1-ssl.mzstatic.com|443|/|*.mzstatic.com
AppleApps|Check of company apps|https|ppq.apple.com|443|/|
AppleApps|App notarization|https|api.apple-cloudkit.com|443|/|
AppleApps|Malware protection updates|https|gateway.icloud.com|443|/|
AppleCertificates|Certificate check|http|ocsp.apple.com|80|/|
AppleCertificates|Certificate check|https|ocsp2.apple.com|443|/|
AppleCertificates|Certificate check|http|crl.apple.com|80|/|
AppleCertificates|Certificate check|http|certs.apple.com|80|/|
AppleCertificates|Certificate check|https|valid.apple.com|443|/|
AppleCertificates|Certificate check|http|crl3.digicert.com|80|/|
AppleCertificates|Certificate check|http|crl4.digicert.com|80|/|
AppleCertificates|Certificate check|http|ocsp.digicert.com|80|/|
ApplePush|Push notifications|tcp|1-courier.push.apple.com|5223||*.push.apple.com
ApplePush|Push notifications, fallback port|tcp|1-courier.push.apple.com|443||*.push.apple.com
Time|Time|udp|time.apple.com|123||
Time|Time|udp|time-macos.apple.com|123||
EOF_ENDPOINTS
}
PROXY=''
seen() { cat "$1.err2" "$1.err" 2>/dev/null | sed -n -E "s/^\* +$2: *//p" | head -n 1 | one_line; }
test_endpoint() { # number, line
  local n="$1" service purpose proto host port path pattern got='' why='' msg='' again='' ip code=1 out="$WORK/net/$1" tab
  tab="$(printf '\t')"
  IFS='|' read -r service purpose proto host port path pattern <<EOF_LINE
$2
EOF_LINE
  case "$proto" in
    http|https)
      # -q: no settings file. The page itself is thrown away.
      set -- -q -sS -v -o /dev/null --connect-timeout 5 --max-time 12
      [ -n "$PROXY" ] && set -- "$@" -x "http://$PROXY"
      got="$(curl "$@" -w '%{http_code}\t%{remote_ip}\t%{time_namelookup}\t%{time_connect}\t%{time_appconnect}\t%{time_total}' "$proto://$host$path" 2> "$out.err")"; code=$?
      # Not trusted: ask once more, only to read the issuer, which shows who opened the connection. Some of Apple's own hosts
      # (gg, ig and skl.apple.com) use a root that only macOS's update software knows: the filter counts those as reached.
      if [ "$code" -eq 60 ]; then again="$(curl "$@" -k -w '%{http_code}' "$proto://$host$path" 2> "$out.err2")"; fi ;;
    tcp)
      if [ -n "$PROXY" ]; then why='This Mac uses a proxy, and this test only connects directly.'; code=''
      else
        ip="$(dscacheutil -q host -a name "$host" 2>/dev/null | sed -n 's/^ip_address: //p' | head -n 1)"
        nc -z -G 5 "$host" "$port" > /dev/null 2> "$out.err"; code=$?; got="$tab$ip"
      fi ;;
    udp) sntp -t 5 "$host" > /dev/null 2> "$out.err"; code=$? ;;
  esac
  # Exactly six fields, whatever was measured.
  got="$(printf '%s' "$got" | awk -F '\t' -v OFS='\t' '{ $1 = $1; for (i = NF + 1; i <= 6; i++) $i = ""; print } END { if (NR == 0) print "\t\t\t\t\t" }')"
  if [ -n "$code" ] && [ "$code" -ne 0 ]; then
    msg="$(sed -n -E 's/^curl: \([0-9]+\) //p' "$out.err" | head -n 1 | one_line)"
    [ -n "$msg" ] || msg="$(grep -v '^[*<>{}]' "$out.err" | tail -n 1 | one_line)"
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$n" "$service" "$purpose" "$proto" "$host" "$port" "$pattern" "$why" "$code" "$got" "$msg" \
    "$(seen "$out" issuer)" "$(seen "$out" subject)" "$(seen "$out" 'expire date')" "$(cat "$out.err2" "$out.err" 2>/dev/null | sed -n -E 's/^\* +SSL connection using ([^ ]+).*/\1/p' | head -n 1)" "$again" > "$out.tsv"
}
proxy_value() { printf '%s\n' "$1" | sed -n -E "s/^ *$2 : //p" | head -n 1; }
network_test() {
  local begin n=0 line stamp meta="$WORK/net.meta" mode=Direct note_text='' settings
  settings="$(scutil --proxy 2>/dev/null)"
  if [ "$(proxy_value "$settings" HTTPSEnable)" = 1 ]; then mode=Named; PROXY="$(proxy_value "$settings" HTTPSProxy):$(proxy_value "$settings" HTTPSPort)"; PROXY="${PROXY##*@}"
  elif [ "$(proxy_value "$settings" ProxyAutoConfigEnable)" = 1 ]; then mode=Pac; note_text="This Mac finds its proxy with a script (PAC). The test doesn't run it, so it connected directly."; fi
  begin=$SECONDS; stamp="$(date -u '+%Y%m%dT%H%M%SZ')"
  printf 'capturedUtc\t%s\ncollectorVersion\t%s\nlistDate\t%s\nproxyMode\t%s\nproxyServer\t%s\nproxyNote\t%s\n' "$(now_utc)" "$COLLECTOR_VERSION" "$LIST_DATE" "$mode" "$PROXY" "$note_text" > "$meta"
  endpoints > "$WORK/endpoints"
  while IFS= read -r line; do
    n=$((n + 1)); test_endpoint "$n" "$line" < /dev/null &
    [ $((n % 16)) -eq 0 ] && wait
  done < "$WORK/endpoints"
  wait
  printf 'durationMs\t%s\n' "$(((SECONDS - begin) * 1000))" >> "$meta"
  cat "$WORK"/net/*.tsv > "$WORK/net.tsv"
  mkdir "$PKG/connectivity"
  if [ "$FILTER_OK" -ne 1 ]; then cp "$WORK/net.tsv" "$PKG/connectivity/$stamp.tsv"; note Endpoint 'Endpoint test' "connectivity/$stamp.tsv" Collected "$n addresses, as a plain list: the filter couldn't run." "$((SECONDS - begin))"
  elif filter network "$meta" "$WORK/net.tsv" > "$PKG/connectivity/$stamp.json" 2> "$WORK/err" && [ -s "$PKG/connectivity/$stamp.json" ]; then note Endpoint 'Endpoint test' "connectivity/$stamp.json" Collected "$n addresses." "$((SECONDS - begin))"
  else discard "package/connectivity/$stamp.json"; note Endpoint 'Endpoint test' '' Failed "$(head -n 1 "$WORK/err")"; fi
}
if [ "$ENDPOINT_TEST" -eq 1 ]; then say 'Endpoint test...'; network_test 2> /dev/null; else note Endpoint 'Endpoint test' '' Skipped 'Turned off for this run.'; fi

# ---------- the record and the ZIP ----------
if [ -n "${SUDO_USER:-}" ]; then RUN_BY='Hand'; elif ps -o comm= -p "$PPID" 2>/dev/null | grep -q -i intune; then RUN_BY='Intune'; else RUN_BY='Unknown'; fi
ZONE="$(readlink /etc/localtime)"; ZONE="${ZONE##*/zoneinfo/}"
[ "$ENDPOINT_TEST" -eq 1 ] && RAN=true || RAN=false
{ printf 'runBy\t%s\ncollectorVersion\t%s\nlistDate\t%s\nstartedUtc\t%s\nfinishedUtc\t%s\n' "$RUN_BY" "$COLLECTOR_VERSION" "$LIST_DATE" "$STARTED" "$(now_utc)"
  printf 'timeZoneId\t%s\nutcOffset\t%s\nosVersion\t%s\nosBuild\t%s\nconsoleUser\t%s\n' "$ZONE" "$(date '+%z')" "$OS_VERSION" "$(sw_vers -buildVersion)" "$CONSOLE_USER"
  printf 'appleLogHours\t%s\nendpointTest\t%s\n' "$APPLE_LOG_HOURS" "$RAN"; } > "$WORK/meta"
write_record() {
  # The plain list is always there, so a run whose filter failed can still be read.
  { printf 'type\trequest\tfile\toutcome\treason\tseconds\n'; cat "$ITEMS"; } > "$PKG/items.tsv"
  if [ "$FILTER_OK" -eq 1 ]; then filter record "$WORK/meta" "$ITEMS" > "$PKG/collection.json" 2>/dev/null; else cp "$WORK/meta" "$PKG/collection.txt"; fi
}
ZIP_KB=0
make_zip() { discard "$ZIP_NAME"; ditto -c -k --norsrc "$PKG" "$WORK/$ZIP_NAME" && ZIP_KB="$(( $(stat -f '%z' "$WORK/$ZIP_NAME") / 1024 + 1 ))"; }
write_record
make_zip || stop "The ZIP couldn't be made."
if [ "$ZIP_KB" -gt "$ZIP_LIMIT_KB" ] && [ -f "$PKG/logs/apple-log.ndjson" ]; then
  discard package/logs/apple-log.ndjson; note AppleLog "Apple's log" '' Skipped 'Left out afterwards: with it, the ZIP was too large for Collect logs in Intune.'
  write_record; make_zip || stop "The ZIP couldn't be made."
fi
chown root:admin "$WORK/$ZIP_NAME" && chmod 640 "$WORK/$ZIP_NAME"
mv -f "$WORK/$ZIP_NAME" "$OUT_DIR/$ZIP_NAME" || stop "The ZIP couldn't be moved to $OUT_DIR."

count() { cut -f4 "$ITEMS" | grep -c "^$1\$"; }
say "Saved $OUT_DIR/$ZIP_NAME ($ZIP_KB KB)."
say "$(count Collected) collected, $(count NotFound) not found, $(count Failed) failed, $(count Skipped) skipped, $(count TimedOut) timed out."
[ "$FILTER_OK" -eq 1 ] || say "The filter couldn't run on this Mac, so profiles and the Platform SSO status were not collected."
say 'It holds names, addresses and logs of this Mac. Share it only with people who may see them.'
exit 0
