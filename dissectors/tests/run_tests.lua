-- Standalone Lua unit tests for UMSH Wireshark dissector modules.
-- Run with: lua run_tests.lua
-- Requires Lua 5.3+ (uses bitwise operators).
-- Does NOT require Wireshark.

-- ─────────────────────────────────────────────────────────────────────────────
-- Minimal Wireshark API stubs (just enough for modules to load without errors)
-- ─────────────────────────────────────────────────────────────────────────────
-- options.lua and keystore.lua have no Wireshark API dependencies.
-- crypto.lua requires luagcrypt; tests skip crypto-level checks when unavailable.

-- ─────────────────────────────────────────────────────────────────────────────
-- Module path setup
-- ─────────────────────────────────────────────────────────────────────────────
local _dir = debug.getinfo(1, "S").source:match("^@(.+/)")
              or debug.getinfo(1, "S").source:match("^@(.+\\)") or "./"
package.path = _dir .. "../umsh/?.lua;" .. package.path

-- ─────────────────────────────────────────────────────────────────────────────
-- Test harness
-- ─────────────────────────────────────────────────────────────────────────────
local passed = 0
local failed = 0

local function hex(s)
  return (s:gsub(".", function(c) return string.format("%02X", c:byte()) end))
end

local function from_hex(h)
  h = h:gsub("%s+", "")
  local b = {}
  for i = 1, #h, 2 do
    b[#b+1] = string.char(tonumber(h:sub(i, i+1), 16))
  end
  return table.concat(b)
end

local function check(name, got, expected)
  if got == expected then
    passed = passed + 1
    io.write(string.format("  PASS  %s\n", name))
  else
    failed = failed + 1
    io.write(string.format("  FAIL  %s\n       got:      %s\n       expected: %s\n",
                           name,
                           type(got)=="string" and hex(got) or tostring(got),
                           type(expected)=="string" and hex(expected) or tostring(expected)))
  end
end

local function section(title)
  io.write(string.format("\n── %s ──\n", title))
end

-- ─────────────────────────────────────────────────────────────────────────────
-- Load modules
-- ─────────────────────────────────────────────────────────────────────────────
local options  = require("options")
local keystore = require("keystore")
local crypto_ok, crypto = pcall(require, "crypto")
if crypto_ok then
  keystore.set_crypto(crypto)
  io.write("crypto.lua loaded: luagcrypt " ..
           (crypto.available() and "AVAILABLE" or "NOT AVAILABLE") .. "\n")
else
  io.write("crypto.lua failed to load: " .. tostring(crypto) .. "\n")
  crypto = nil
end

-- ─────────────────────────────────────────────────────────────────────────────
-- ARNCE / HAM-64 decode tests
-- ─────────────────────────────────────────────────────────────────────────────
section("ARNCE decode")

-- "SJC"—from Example 7 Region option value 78 53
-- chunk = 0x7853 = 30803
-- c0 = floor(30803/1600)%40 = floor(19.25)%40 = 19 → S
-- c1 = floor(30803/40)%40  = floor(770.075)%40 = 770%40 = 10 → J
-- c2 = 30803%40 = 3 → C
check("ARNCE 0x7853 = SJC",  options.decode_arnce(from_hex("7853")), "SJC")

-- All-zero chunk = end of callsign → empty string
check("ARNCE 0x0000 = ''",   options.decode_arnce(from_hex("0000")), "")

-- Single letter A: c0=1, val = 1*1600+0*40+0 = 1600 = 0x0640
check("ARNCE 0x0640 = A",    options.decode_arnce(from_hex("0640")), "A")

-- Two-letter short codes pad with NUL, which terminates the reading:
-- "US" = 21*1600 + 19*40 = 0x8638, "WA" = 23*1600 + 1*40 = 0x8FE8.
check("ARNCE 0x8638 = US",   options.decode_arnce(from_hex("8638")), "US")
check("ARNCE 0x8FE8 = WA",   options.decode_arnce(from_hex("8FE8")), "WA")

-- A short code may bear digits; it simply has no reading the dissector will
-- show. "W7" = 23*1600 + 34*40 = 0x9510, digits starting at index 27.
check("ARNCE 0x9510 = W7",   options.decode_arnce(from_hex("9510")), "W7")

-- ─────────────────────────────────────────────────────────────────────────────
-- Options codec tests
-- ─────────────────────────────────────────────────────────────────────────────
section("Options codec")

-- Example 7 options block: 70 42 78 53 FF
-- Option 7 (Trace), delta=7, len=0
-- Option 11 (Region), delta=4, len=2, value=78 53
-- End marker FF
local opts7 = from_hex("70 427853 FF")

local nums, vals = {}, {}
for num, val, consumed in options.decode(opts7, 1) do
  nums[#nums+1] = num
  vals[#vals+1] = val
end
check("options Example7: count",    #nums, 2)
check("options Example7: opt[1] num", nums[1], 7)
check("options Example7: opt[1] val", vals[1], "")
check("options Example7: opt[2] num", nums[2], 11)
check("options Example7: opt[2] val", vals[2], from_hex("7853"))

-- scan_length should return 5 (3 + 1 + 1 for FF)
check("options Example7: scan_length", options.scan_length(opts7, 1), 5)

-- Static-option flag (bit 1 of option number)
check("is_static(11)", options.is_static(11), false)  -- Region = 11 = 0b1011 → bit1=1 → dynamic
check("is_static(7)",  options.is_static(7),  false)  -- Trace = 7 = 0b0111 → bit1=1 → dynamic
check("is_dynamic(8)", options.is_dynamic(8), false)  -- Ack MIC = 8 = 0b1000 → static

-- The two critical classes, by the low four bits: forwarding-critical is
-- bit 0; delivery-critical is a static option with bits 2 and 3 set.
local function classes(n)
  return tostring(options.is_forwarding_critical(n)) .. "/"
      .. tostring(options.is_delivery_critical(n))
end
check("option 1 is forwarding-critical only", classes(1), "true/false")
check("option 12 is delivery-critical only", classes(12), "false/true")
check("option 13 is both", classes(13), "true/true")
check("option 15 is forwarding-critical only (dynamic)", classes(15), "true/false")
for _, n in ipairs({6, 14, 16, 22}) do
  check(string.format("option %d is neither", n), classes(n), "false/false")
end
check("option 28 is delivery-critical only", classes(28), "false/true")
check("label for 13 names both classes",
      options.criticality_label(13), "[Forwarding-Critical, Delivery-Critical]")
check("label for 12", options.criticality_label(12), "[Delivery-Critical]")
check("label for 1",  options.criticality_label(1),  "[Forwarding-Critical]")
check("label for 6 is empty", options.criticality_label(6), "")

-- An option number is 16 bits: a running total past 0xFFFF is malformed.
-- E FF FF 0 0: delta = 0xFEF2 + 269 = 0xFFFF, then 1 0: delta 1 → 0x10000.
local function decode_all(block)
  local out = {}
  local ok, err = pcall(function()
    for num in options.decode(block, 1) do out[#out + 1] = num end
  end)
  return ok, err, out
end
local ok_max, _, max_nums = decode_all(from_hex("E0 FEF2 FF"))
check("option 0xFFFF decodes", ok_max and max_nums[1], 0xFFFF)
local ok_over, err_over = decode_all(from_hex("E0 FEF2 10 FF"))
check("option number past 0xFFFF is an error", ok_over, false)
check("option number past 0xFFFF is reported malformed",
      tostring(err_over):sub(1, #options.MALFORMED_PREFIX), options.MALFORMED_PREFIX)
-- An extended delta that does not fit 16 bits is malformed in itself.
local ok_ext, err_ext = decode_all(from_hex("E0 FFFF FF"))
check("extended delta past 0xFFFF is reported malformed",
      not ok_ext and tostring(err_ext):sub(1, #options.MALFORMED_PREFIX),
      options.MALFORMED_PREFIX)
check("scan_length refuses an option number past 0xFFFF",
      pcall(options.scan_length, from_hex("E0 FEF2 10 FF"), 1), false)

-- ── Trace value forms ──
local function trace_summary(value_hex)
  local t = options.parse_trace(from_hex(value_hex))
  if not t then return "malformed" end
  local parts = {t.form}
  for _, e in ipairs(t.entries) do
    parts[#parts + 1] = hex(e.hint) .. (e.rssi and string.format("@%d/%d", e.rssi, e.snr) or "")
  end
  return table.concat(parts, " ")
end
check("trace: empty is a complete trace with signal", trace_summary(""), "signal")
check("trace: records with signal, most recent first",
      trace_summary("ED54 5A32 6C28 78E2"), "signal ED54@90/50 6C28@120/-30")
check("trace: a record whose hint begins FE is still a record",
      trace_summary("FE01 0000"), "signal FE01@0/0")
check("trace: FE is complete, hints only", trace_summary("FE ED54 6C28"), "hints ED54 6C28")
check("trace: a lone FE is valid", trace_summary("FE"), "hints")
check("trace: FF is truncated, hints only", trace_summary("FF ED54"), "truncated ED54")
check("trace: a lone FF is valid", trace_summary("FF"), "truncated")
check("trace: length 2 mod 4 is malformed", trace_summary("ED54"), "malformed")
check("trace: length 6 is malformed", trace_summary("ED54 5A32 6C28"), "malformed")
check("trace: odd length without a sentinel is malformed", trace_summary("ED 546C"), "malformed")
check("trace: sentinel then half a hint is malformed", trace_summary("FE 01"), "malformed")
check("trace: FF then two and a half hints is malformed",
      trace_summary("FF 0102 0304 05"), "malformed")

-- ── Route Retry count ──
-- Count 1 is an empty value, 2 and 3 one byte. A one-byte value above 3
-- reads as 3; anything else reads as 1. The second result says whether a
-- sender may write the value.
local function retry_count(value_hex)
  local count, canonical = options.route_retry_count(from_hex(value_hex))
  return string.format("%d/%s", count, tostring(canonical))
end
check("route retry: empty is count 1",           retry_count(""),     "1/true")
check("route retry: 02 is count 2",              retry_count("02"),   "2/true")
check("route retry: 03 is count 3",              retry_count("03"),   "3/true")
check("route retry: 07 reads as 3",              retry_count("07"),   "3/false")
check("route retry: FF reads as 3",              retry_count("FF"),   "3/false")
check("route retry: 00 reads as 1",              retry_count("00"),   "1/false")
check("route retry: 01 reads as 1, not written", retry_count("01"),   "1/false")
check("route retry: a 2-byte value reads as 1",  retry_count("0203"), "1/false")

-- ─────────────────────────────────────────────────────────────────────────────
-- Keystore rebuild / lookup tests
-- ─────────────────────────────────────────────────────────────────────────────
section("Keystore")

local NODE_A_PUB = ("ED54A59FB1AC3A5123935136294 1B868E85A60E3D7B2485D828821DC7A69C279"):gsub("%s","")
local NODE_B_PUB = "6C28FD058C18C88C6CCE2AF981D2D11C851B123ED5B69B7876773ED099EA3F83"
-- 32 bytes: the all-0x5A group key from docs/protocol-legacy/src/test-vectors.md,
-- whose group hint is B0 8D.
local GROUP_KEY   = ("5A"):rep(32)

keystore.rebuild(
  NODE_A_PUB .. ":NodeA\n" .. NODE_B_PUB .. ":NodeB",
  "",  -- no privkeys
  GROUP_KEY .. ":TestGroup"
)

-- Hint lookups
check("lookup NodeA by hint",
      keystore.lookup_node(from_hex("ED54A5")), "NodeA")
check("lookup NodeB by hint",
      keystore.lookup_node(from_hex("6C28FD")), "NodeB")
check("lookup unknown hint",
      keystore.lookup_node(from_hex("000000")), nil)

-- Full-key lookup
check("lookup NodeA by full key",
      keystore.lookup_node_by_key(from_hex(NODE_A_PUB)), "NodeA")

-- ─────────────────────────────────────────────────────────────────────────────
-- Option registry
-- Every option the spec defines should be named; a gap here is an option
-- the dissector renders as a bare "Option N" with its value undecoded.
-- See the Defined Options table in docs/protocol-legacy/src/packet-options.md.
-- ─────────────────────────────────────────────────────────────────────────────
section("Option registry")

local SPEC_OPTIONS = {
  [0]  = "Frame Signature",   [1]  = "Unassigned",
  [2]  = "Unassigned",        [3]  = "Source Route",
  [4]  = "Operator Callsign", [5]  = "Min RSSI",
  [6]  = "Route Retry",       [7]  = "Trace",
  [8]  = "Ack MIC",           [9]  = "Min SNR",
  [10] = "Unassigned",        [11] = "Region",
  [15] = "Station Callsign",
}

for num = 0, 15 do
  check(string.format("option %d (%s) is named", num, tostring(SPEC_OPTIONS[num])),
        options.KNOWN_OPTION_NAMES[num], SPEC_OPTIONS[num])
end
check("frame signature is option 0",   options.OPT_FRAME_SIGNATURE, 0)
check("frame signature is 68 bytes",   options.FRAME_SIGNATURE_LEN, 68)
check("trace is option 7",             options.OPT_TRACE, 7)
check("station callsign is option 15", options.OPT_STATION_CALLSIGN, 15)
check("fence is option 257",           options.OPT_FENCE, 257)
check("option 257 is named Fence",     options.KNOWN_OPTION_NAMES[257], "Fence")
check("the fence is forwarding-critical only",
      options.is_forwarding_critical(257) and not options.is_delivery_critical(257), true)
check("option 254 is not named", options.KNOWN_OPTION_NAMES[254], nil)

-- Options a sender MUST NOT include more than one of.
check("frame signature is single-occurrence",
      options.SINGLETON_OPTIONS[options.OPT_FRAME_SIGNATURE], true)
check("trace is single-occurrence",
      options.SINGLETON_OPTIONS[options.OPT_TRACE], true)
check("route retry is single-occurrence",
      options.SINGLETON_OPTIONS[options.OPT_ROUTE_RETRY], true)
check("region is single-occurrence",
      options.SINGLETON_OPTIONS[options.OPT_REGION], true)

-- Classification comes from the option number's low bits.
check("frame signature is static",               options.is_static(0), true)
check("frame signature is not forwarding-critical", options.is_forwarding_critical(0), false)
check("frame signature is not delivery-critical",   options.is_delivery_critical(0), false)
check("trace is forwarding-critical",            options.is_forwarding_critical(7), true)
check("trace is dynamic",                        options.is_static(7),   false)
check("station callsign is forwarding-critical", options.is_forwarding_critical(15), true)
check("station callsign is dynamic",             options.is_static(15),  false)
check("source route is forwarding-critical",     options.is_forwarding_critical(3), true)
check("route retry is dynamic",                  options.is_static(6),   false)
check("ack mic is static",                       options.is_static(8),   true)

-- ─────────────────────────────────────────────────────────────────────────────
-- Canonical address presentation
-- Vectors from crates/umsh-core/src/base58.rs, which is the definition.
-- ─────────────────────────────────────────────────────────────────────────────
section("Base58 addresses")

local base58 = require("base58")

check("encode32 all-zero = 44 ones",
      base58.encode32(string.rep("\x00", 32)), ("1"):rep(44))
check("encode32 all-FF",
      base58.encode32(string.rep("\xFF", 32)),
      "JEKNVnkbo3jma5nREBBJCDoXFVeKkD56V3xKrvRmWxFG")
check("encode32 value 1 (fixed width, left-padded)",
      base58.encode32(string.rep("\x00", 31) .. "\x01"), ("1"):rep(43) .. "2")

local seq = {}
for i = 0, 31 do seq[#seq+1] = string.char(i) end
check("encode32 00..1F",
      base58.encode32(table.concat(seq)),
      "111thX6LZfHDZZKUs92febYZhYRcXddmzfzF2NvTkPNE")

check("encode32 rejects wrong length", base58.encode32("\x00"), nil)

-- Star truncation: characters are emitted only while every key matching the
-- hint would produce them, so the star marks where the hint stops proving.
check("node hint ED54A5",   base58.node_hint(from_hex("ED54A5")),   "GySV")
check("node hint 6C28FD",   base58.node_hint(from_hex("6C28FD")),   "8HDH")
check("repeater hint ED54",   base58.repeater_hint(from_hex("ED54")),   "Gy*")
check("repeater hint 6C28",   base58.repeater_hint(from_hex("6C28")),   "8H*")
check("node hint never exceeds its budget",
      #base58.node_hint(from_hex("000000")) <= 4, true)
check("hint agrees with the full key it came from",
      base58.encode32(from_hex(NODE_A_PUB)):sub(1, 4),
      base58.node_hint(from_hex("ED54A5")))

check("node hint carries the byte form",
      base58.node_hint_full(from_hex("ED54A5")), "GySV (ED:54:A5)")
check("repeater hint carries the byte form",
      base58.repeater_hint_full(from_hex("ED54")), "Gy* (ED:54)")
check("addr picks the full key form by length",
      base58.addr(from_hex(NODE_A_PUB)),
      "GySVDr1omr3GTodgWFH7qD1ZKav9C5NMPFjdpwb33LvU")

-- Decoding, so an address can be pasted back in wherever one is displayed.
check("decode32 round-trips Node A",
      base58.decode32(base58.encode32(from_hex(NODE_A_PUB))), from_hex(NODE_A_PUB))
check("decode32 all-zero", base58.decode32(("1"):rep(44)), string.rep("\0", 32))
check("decode32 all-FF",
      base58.decode32("JEKNVnkbo3jma5nREBBJCDoXFVeKkD56V3xKrvRmWxFG"),
      string.rep("\xFF", 32))
-- The alphabet leaves out 0/O/I/l so the characters people misread are
-- rejected outright rather than decoded as something else.
check("decode32 rejects '0'", base58.decode32(("1"):rep(43) .. "0"), nil)
check("decode32 rejects 'O'", base58.decode32(("1"):rep(43) .. "O"), nil)
check("decode32 rejects a short string", base58.decode32("111"), nil)
check("decode32 rejects a value over 32 bytes", base58.decode32(("z"):rep(44)), nil)

-- ─────────────────────────────────────────────────────────────────────────────
-- Keystore rebuild_from_uat tests
-- ─────────────────────────────────────────────────────────────────────────────
section("Keystore UAT")

keystore.rebuild_from_uat({
  {"pubkey",  NODE_A_PUB, "UatNodeA"},
  {"pubkey",  NODE_B_PUB, "UatNodeB"},
})

check("UAT lookup NodeA by hint",
      keystore.lookup_node(from_hex("ED54A5")), "UatNodeA")
check("UAT lookup NodeB by hint",
      keystore.lookup_node(from_hex("6C28FD")), "UatNodeB")
check("UAT lookup NodeA by full key",
      keystore.lookup_node_by_key(from_hex(NODE_A_PUB)), "UatNodeA")

for _, row_type in ipairs({"group", "channel"}) do
  keystore.rebuild_from_uat({{row_type, GROUP_KEY, "UatGroup"}})
  local loaded = keystore.get_all_groups()
  check("UAT " .. row_type .. " row loads a group key",
        #loaded == 1 and loaded[1].name, "UatGroup")
end

-- ─────────────────────────────────────────────────────────────────────────────
-- Key file
-- The key file is applied after the preferences and adds to them.
-- ─────────────────────────────────────────────────────────────────────────────
section("Key file")

local keyfile_path = os.tmpname()
local keyfile = assert(io.open(keyfile_path, "w"))
keyfile:write("[nodes]\n" .. NODE_B_PUB .. ":FileNodeB\n")
keyfile:close()

keystore.rebuild(NODE_A_PUB .. ":PrefNodeA", "", "")
keystore.load_keyfile(keyfile_path)
os.remove(keyfile_path)

check("key file entry resolves",
      keystore.lookup_node_by_key(from_hex(NODE_B_PUB)), "FileNodeB")
check("preference entry survives the key file",
      keystore.lookup_node_by_key(from_hex(NODE_A_PUB)), "PrefNodeA")

-- Both headers of the group section load group keys.
for _, header in ipairs({"[groups]", "[channels]"}) do
  local path = os.tmpname()
  local file = assert(io.open(path, "w"))
  file:write("[nodes]\n" .. NODE_B_PUB .. ":FileNodeB\n"
             .. header .. "\n" .. GROUP_KEY .. ":FileGroup\n")
  file:close()

  keystore.rebuild("", "", "")
  keystore.load_keyfile(path)
  os.remove(path)

  local loaded = keystore.get_all_groups()
  check("key file " .. header .. " section loads a group key",
        #loaded == 1 and loaded[1].name, "FileGroup")
  check("key file " .. header .. " line is not read as a node",
        keystore.lookup_node_by_key(from_hex(GROUP_KEY)), nil)
end

-- ─────────────────────────────────────────────────────────────────────────────
-- Key input forms
-- Anywhere a key is configured, it may be written the way the rest of the
-- project writes one: hex, base58, or the matching URI.
-- ─────────────────────────────────────────────────────────────────────────────
section("Key input forms")

local NODE_A_B58 = "GySVDr1omr3GTodgWFH7qD1ZKav9C5NMPFjdpwb33LvU"

keystore.rebuild(NODE_A_B58 .. ":FromBase58", "", "")
check("node key as base58",
      keystore.lookup_node_by_key(from_hex(NODE_A_PUB)), "FromBase58")

keystore.rebuild("umsh:n:" .. NODE_A_B58 .. ":FromUri", "", "")
check("node key as umsh:n: URI",
      keystore.lookup_node_by_key(from_hex(NODE_A_PUB)), "FromUri")

-- URIs carry `?k=v` parameters; the key is what precedes them.
keystore.rebuild("umsh:n:" .. NODE_A_B58 .. "?n=Base%20Camp:WithParams", "", "")
check("node URI with parameters",
      keystore.lookup_node_by_key(from_hex(NODE_A_PUB)), "WithParams")

keystore.rebuild(NODE_A_PUB .. ":FromHex", "", "")
check("node key as hex still works",
      keystore.lookup_node_by_key(from_hex(NODE_A_PUB)), "FromHex")

-- A label is optional, and a key with none still lands.
keystore.rebuild(NODE_A_B58, "", "")
check("base58 key with no label",
      keystore.lookup_node_by_key(from_hex(NODE_A_PUB)), "")

-- Garbage is dropped rather than half-read.
keystore.rebuild("not-a-key:Nope\n" .. NODE_A_B58 .. ":Good", "", "")
check("malformed key line is skipped",
      keystore.lookup_node_by_key(from_hex(NODE_A_PUB)), "Good")

-- A URI of the wrong kind is refused rather than read as this kind of key.
keystore.rebuild("umsh:gk:" .. NODE_A_B58 .. ":WrongScheme", "", "")
check("group-key URI is not accepted as a node",
      keystore.lookup_node_by_key(from_hex(NODE_A_PUB)), nil)

-- Group keys take the same forms, and the hint derives either way.
if crypto then
  local GROUP_B58 = base58.encode32(from_hex(GROUP_KEY))
  keystore.rebuild("", "", GROUP_B58 .. ":GroupFromBase58")
  local group = keystore.get_group_by_hint(from_hex("B08D"))
  check("group key as base58", group and group.name, "GroupFromBase58")

  keystore.rebuild("", "", "umsh:gk:" .. GROUP_B58 .. ":GroupFromUri")
  group = keystore.get_group_by_hint(from_hex("B08D"))
  check("group key as umsh:gk: URI", group and group.name, "GroupFromUri")

  keystore.rebuild("", "", "umsh:ck:" .. GROUP_B58 .. ":GroupFromOldUri")
  group = keystore.get_group_by_hint(from_hex("B08D"))
  check("group key as deprecated umsh:ck: URI", group and group.name, "GroupFromOldUri")

  -- Private keys too, checked through the X25519 public key they derive.
  keystore.rebuild("", NODE_A_B58 .. ":SeedFromBase58", "")
  local pks = keystore.get_all_privkeys()
  check("private key as base58", #pks == 1 and pks[1].seed_bytes, from_hex(NODE_A_PUB))
end

-- ─────────────────────────────────────────────────────────────────────────────
-- Well-known groups
-- The keys derive from names the spec fixes, so both the keys and the
-- group hints they hash to are constants a capture can rely on.
-- ─────────────────────────────────────────────────────────────────────────────
section("Well-known groups")

if not crypto then
  io.write("  SKIP  (crypto module not loaded)\n")
else
  check("Public group key",
        crypto.hmac_sha256("UMSH-CHANNEL-V1", "public"),
        from_hex("fb9b7adddc36e25d01f4c90e6babd20212536985dbcd8e5c3971375b6d511b51"))
  check("emergency group key",
        crypto.hmac_sha256("UMSH-CHANNEL-V1", "emergency"),
        from_hex("a11c5e7491f9622ba7c05ae417e47135b9b392d5939b338849cd6fc2b4ba9cf2"))

  -- Added on top of whatever the operator configured, and findable by the
  -- 2-byte group hint that appears on the wire.
  keystore.rebuild("", "", "")
  keystore.add_builtin_groups()

  local pub = keystore.get_group_by_hint(from_hex("0AD6"))
  check("Public group hint 0AD6 resolves",    pub and pub.builtin, "public")
  local emg = keystore.get_group_by_hint(from_hex("26C7"))
  check("emergency group hint 26C7 resolves", emg and emg.builtin, "emergency")
  check("built-in groups carry transport keys",
        pub and pub.derived_keys and #pub.derived_keys.k_enc, 32)
  check("built-in group count", #keystore.get_all_groups(), 2)

  -- A hand-configured well-known group keeps its own label rather than
  -- gaining a second entry under the same key.
  keystore.rebuild("", "", "umsh:cs:public:MyPublic")
  check("deprecated umsh:cs: line is read", #keystore.get_all_groups(), 1)
  keystore.rebuild("", "", "umsh:gs:public:MyPublic")
  keystore.add_builtin_groups()
  check("configured well-known group is not duplicated",
        #keystore.get_all_groups(), 2)
  local mine = keystore.get_group_by_hint(from_hex("0AD6"))
  check("configured label wins", mine and mine.name, "MyPublic")
  check("configured entry still tagged built-in", mine and mine.builtin, "public")
end

-- ─────────────────────────────────────────────────────────────────────────────
-- Group URI parameters
-- Neither a query nor a fragment says anything about the key (UEP-0019), so a
-- URI carrying them loads the same key and group hint as the bare one.
-- ─────────────────────────────────────────────────────────────────────────────
section("Group URI parameters")

if not crypto then
  io.write("  SKIP  (crypto module not loaded)\n")
else
  local function summary()
    local parts = {}
    for _, group in ipairs(keystore.get_all_groups()) do
      parts[#parts + 1] = hex(group.raw_key_bytes) .. "/"
        .. hex(group.group_hint or "") .. "/" .. group.name
    end
    return table.concat(parts, " ")
  end
  local function from_line(line)
    keystore.rebuild("", "", line)
    return summary()
  end
  local function from_row(uri, label)
    keystore.rebuild_from_uat({{"group", uri, label or ""}})
    return summary()
  end

  local PUBLIC_KEY = "FB9B7ADDDC36E25D01F4C90E6BABD20212536985DBCD8E5C3971375B6D511B51"
  local function public(name) return PUBLIC_KEY .. "/0AD6/" .. name end

  for _, case in ipairs({
    -- {URI, the name it goes by without a label}
    {"umsh:gs:public",                               "public"},
    {"umsh:gs:public?mr=SJC",                        "public"},
    {"umsh:gs:public?n=Trail%20Crew;mh=3;r=SJC",     "public"},
    {"umsh:gs:public?mh=3&r=SJC",                    "public"},
    {"umsh:gs:public?",                              "public"},
    {"umsh:gs:public#frag",                          "public"},
    {"umsh:cs:public?r=SJC",                         "public"},
    {"umsh:gs:%50ublic?r=SJC",                       "%50ublic"},
  }) do
    local uri, name = case[1], case[2]
    check("line " .. uri, from_line(uri), public(name))
    check("line " .. uri .. " with a label",
          from_line(uri .. ":Mine"), public("Mine"))
    check("row " .. uri, from_row(uri), public(name))
    check("row " .. uri .. " with a label",
          from_row(uri, "Mine"), public("Mine"))
  end
  check("empty label falls back to the name",
        from_line("umsh:gs:public?r=SJC:"), public("public"))

  -- Parameters are cut off before the name is percent-decoded, so an escaped
  -- "?" or "#" belongs to the name.
  for _, case in ipairs({{"a%3Fb", "a?b"}, {"a%23b", "a#b"}}) do
    local escaped, decoded = case[1], case[2]
    from_line("umsh:gs:" .. escaped .. "?r=SJC")
    local group = keystore.get_all_groups()[1]
    check("escaped separator stays in the name " .. escaped,
          group and group.raw_key_bytes,
          crypto.hmac_sha256("UMSH-CHANNEL-V1", decoded))
  end

  check("line with an empty name is dropped", from_line("umsh:gs:?r=SJC"), "")
  check("row with an empty name is dropped",  from_row("umsh:gs:?r=SJC"), "")
  check("row with a third segment is dropped", from_row("umsh:gs:a:b"), "")

  local GROUP_B58 = base58.encode32(from_hex(GROUP_KEY))
  local function keyed(name) return GROUP_KEY:upper() .. "/B08D/" .. name end
  for _, uri in ipairs({
    "umsh:gk:" .. GROUP_B58,
    "umsh:gk:" .. GROUP_B58 .. "?n=Trail%20Crew;mh=3;r=SJC",
    "umsh:gk:" .. GROUP_B58 .. "#frag",
    "umsh:ck:" .. GROUP_B58 .. "?mh=3",
  }) do
    local what = uri:gsub(GROUP_B58, "<key>")
    check("line " .. what, from_line(uri), keyed(""))
    check("line " .. what .. " with a label",
          from_line(uri .. ":Mine"), keyed("Mine"))
    check("row " .. what, from_row(uri, "Mine"), keyed("Mine"))
  end
end

-- Restore original keystore state for crypto tests
keystore.rebuild(
  NODE_A_PUB .. ":NodeA\n" .. NODE_B_PUB .. ":NodeB",
  "",
  GROUP_KEY .. ":TestGroup"
)

-- ─────────────────────────────────────────────────────────────────────────────
-- Pure-Lua Curve25519 tests (no luagcrypt required)
-- ─────────────────────────────────────────────────────────────────────────────
section("Curve25519 field arithmetic (pure Lua)")

if not crypto then
  io.write("  SKIP  (crypto module not loaded)\n")
else
  local NODE_A_PUB_BYTES = from_hex(NODE_A_PUB)
  local NODE_B_PUB_BYTES = from_hex(NODE_B_PUB)

  -- Ed25519 pubkey → X25519 pubkey via birational map u=(1+y)/(1-y)
  local ok_a, x25519_pub_a = pcall(crypto.ed25519_pub_to_x25519_pub, NODE_A_PUB_BYTES)
  if ok_a and x25519_pub_a then
    check("Node A Ed25519→X25519 pub",
          x25519_pub_a,
          from_hex("C2317931C46F852F8FA27414BDCB38427BC0F64403FC91625970AE5E90BB4C47"))
  else
    io.write("  FAIL  Node A Ed25519→X25519 (error: " .. tostring(x25519_pub_a) .. ")\n")
    failed = failed + 1
  end

  local ok_b, x25519_pub_b = pcall(crypto.ed25519_pub_to_x25519_pub, NODE_B_PUB_BYTES)
  if ok_b and x25519_pub_b then
    check("Node B Ed25519→X25519 pub",
          x25519_pub_b,
          from_hex("EFD41284A068945CFEB2AF55C3387B20D5D64DFD50F5A610FF02E74DDF5D315C"))
  else
    io.write("  FAIL  Node B Ed25519→X25519 (error: " .. tostring(x25519_pub_b) .. ")\n")
    failed = failed + 1
  end

  -- X25519 DH with known scalar (hardcoded, no SHA-512 needed)
  local known_scalar = from_hex(
    "704699DC8006747306EBB5B84383B885056F9335D18790AC82CAA132BDE7E14B")
  if ok_b and x25519_pub_b then
    local ok_s, ss = pcall(crypto.x25519, known_scalar, x25519_pub_b)
    if ok_s and ss then
      check("X25519 DH shared secret",
            ss, from_hex("5ADD834FC109FAD52F041C5AF84A7966526D364D1895AFFCD794E044F3A9DB14"))
    else
      io.write("  FAIL  X25519 DH (error: " .. tostring(ss) .. ")\n")
      failed = failed + 1
    end
  end

  -- X25519 pubkey from scalar * basepoint should match birational result
  if ok_a then
    local base = string.char(9) .. string.rep("\0", 31)
    local ok_xp, x25519_self = pcall(crypto.x25519, known_scalar, base)
    if ok_xp and x25519_self then
      check("X25519 scalar*base matches birational",
            x25519_self,
            from_hex("C2317931C46F852F8FA27414BDCB38427BC0F64403FC91625970AE5E90BB4C47"))
    else
      io.write("  FAIL  X25519 scalar*base (error: " .. tostring(x25519_self) .. ")\n")
      failed = failed + 1
    end
  end

  -- Seed → X25519 scalar (uses pure-Lua SHA-512, no luagcrypt needed)
  local NODE_A_SEED = from_hex(
    "1112131415161718191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F30")
  local ok_sc, scalar = pcall(crypto.ed25519_seed_to_x25519_scalar, NODE_A_SEED)
  if ok_sc and scalar then
    check("Seed→X25519 scalar (pure-Lua SHA-512)",
          scalar,
          from_hex("704699DC8006747306EBB5B84383B885056F9335D18790AC82CAA132BDE7E14B"))
  else
    io.write("  FAIL  Seed→scalar (error: " .. tostring(scalar) .. ")\n")
    failed = failed + 1
  end

  -- Full seed → X25519 pubkey (SHA-512 + Montgomery ladder, no luagcrypt)
  if ok_sc then
    local ok_xp2, xpub = pcall(crypto.x25519_pubkey_from_seed, NODE_A_SEED)
    if ok_xp2 and xpub then
      check("Seed→X25519 pubkey (pure Lua end-to-end)",
            xpub,
            from_hex("C2317931C46F852F8FA27414BDCB38427BC0F64403FC91625970AE5E90BB4C47"))
    else
      io.write("  FAIL  Seed→X25519 pubkey (error: " .. tostring(xpub) .. ")\n")
      failed = failed + 1
    end
  end

  -- Seed → Ed25519 public key (a·B on the Edwards curve): the fixed node
  -- seeds from umsh/src/test_vectors.rs and RFC 8032 §7.1 tests 1 and 2.
  local NODE_B_SEED = from_hex(
    "3132333435363738393A3B3C3D3E3F404142434445464748494A4B4C4D4E4F50")
  for _, case in ipairs({
    {"node A", NODE_A_SEED, NODE_A_PUB_BYTES},
    {"node B", NODE_B_SEED, NODE_B_PUB_BYTES},
    {"RFC 8032 test 1",
     from_hex("9D61B19DEFFD5A60BA844AF492EC2CC44449C5697B326919703BAC031CAE7F60"),
     from_hex("D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511A")},
    {"RFC 8032 test 2",
     from_hex("4CCD089B28FF96DA9DB6C346EC114E0F5B8A319F35ABA624DA8CF6ED4FB8A6FB"),
     from_hex("3D4017C3E843895A92B70AA74D1B7EBC9C982CCF2EC4968CC0CD55F12AF4660C")},
  }) do
    local ok_ed, pub = pcall(crypto.ed25519_pubkey_from_seed, case[2])
    check("Seed→Ed25519 pubkey, " .. case[1], ok_ed and pub, case[3])
  end

  -- A private-key entry carries the seed's public key and hint.
  keystore.rebuild("", hex(NODE_B_SEED) .. ":NodeB", "")
  local pk_b = keystore.get_all_privkeys()[1]
  check("private-key entry has its Ed25519 pubkey", pk_b and pk_b.ed25519_pubkey,
        NODE_B_PUB_BYTES)
  check("private-key entry has its hint", pk_b and pk_b.hint3_bytes, from_hex("6C28FD"))
  check("a seed's hint offers its key as a peer",
        keystore.peer_keys(from_hex("6C28FD"))[1], NODE_B_PUB_BYTES)
  check("a full SRC is its own peer key",
        keystore.peer_keys(NODE_A_PUB_BYTES)[1], NODE_A_PUB_BYTES)
  check("an unknown hint offers no peer key", #keystore.peer_keys(from_hex("ED54A5")), 0)
  keystore.rebuild(
    NODE_A_PUB .. ":NodeA\n" .. NODE_B_PUB .. ":NodeB",
    "",
    GROUP_KEY .. ":TestGroup"
  )

  -- HMAC-SHA256 test (RFC 4231 test case 2)
  local hmac_key  = from_hex("4a656665")  -- "Jefe"
  local hmac_data = "what do ya want for nothing?"
  local hmac_out  = crypto.hmac_sha256(hmac_key, hmac_data)
  check("HMAC-SHA256 (RFC 4231 #2)",
        hmac_out,
        from_hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"))

  -- HKDF test: derive the group hint for the all-5A key → B08D.
  -- HKDF is HMAC-SHA256 all the way down, so this runs with no AES backend.
  local group_hint = crypto.derive_group_hint(from_hex(GROUP_KEY))
  check("HKDF derive_group_hint(5A*32) = B08D", group_hint, from_hex("B08D"))
end

-- ─────────────────────────────────────────────────────────────────────────────
-- Crypto tests (requires luagcrypt for HKDF, AES-CMAC, AES-CTR, SHA-512)
-- ─────────────────────────────────────────────────────────────────────────────
section("Crypto (requires luagcrypt)")

if not (crypto and crypto.available()) then
  io.write("  SKIP  (luagcrypt not available)\n")
else
  -- HKDF: group hint derivation for all-5A group key → B0 8D
  local group_key_bytes = from_hex(GROUP_KEY)
  local group_hint = crypto.derive_group_hint(group_key_bytes)
  check("derive_group_hint(5A*32) = B08D",
        group_hint, from_hex("B08D"))

  -- Group keys derivation (64-byte HKDF output, S2V key first)
  local dk = crypto.derive_group_keys(group_key_bytes)
  check("derive_group_keys: got k_enc", dk and #dk.k_enc == 32, true)
  check("derive_group_keys: got k_mic", dk and #dk.k_mic == 32, true)
  check("derive_group_keys: group_hint", dk and dk.group_hint, from_hex("B08D"))

  -- Keystore group entry should now have group_hint after rebuild+refresh
  keystore.refresh_group_crypto()
  local group = keystore.get_group_by_hint(from_hex("B08D"))
  check("keystore group lookup by B08D",
        group and group.name, "TestGroup")
  check("keystore group has derived_keys",
        group and group.derived_keys ~= nil, true)

  -- CTR IV construction (RFC 5297 §2.6: top bit of bytes 9 and 13 cleared)
  local mic_ff = string.rep("\xFF", 16)
  local iv_ff = crypto.build_ctr_iv(mic_ff, "")
  check("build_ctr_iv masks byte 9",  iv_ff:byte(9),  0x7F)
  check("build_ctr_iv masks byte 13", iv_ff:byte(13), 0x7F)
  check("build_ctr_iv leaves other bytes", iv_ff:sub(1, 8), string.rep("\xFF", 8))

  local mic_16 = from_hex(("EA32F49109E8D4E60116 73C15B3184F0"):gsub("%s",""))
  local secinfo = from_hex(("E000000 02A"):gsub("%s",""))
  local iv = crypto.build_ctr_iv(mic_16, secinfo)
  -- 16-byte MIC → IV = masked MIC (SECINFO truncated away; this MIC's
  -- bytes 9 and 13 already have clear top bits, so the mask is identity)
  check("build_ctr_iv(16B mic) = masked mic", iv, mic_16)

  local mic_4 = from_hex("EA32F491")
  local iv4 = crypto.build_ctr_iv(mic_4, secinfo)
  -- 4-byte MIC + 5-byte SECINFO = 9 bytes → pad to 16 (secinfo byte at
  -- position 9 is 0x2A, top bit already clear)
  check("build_ctr_iv(4B mic) len=16", #iv4, 16)
  check("build_ctr_iv(4B mic) prefix", iv4:sub(1,4), mic_4)
  check("build_ctr_iv(4B mic) secinfo", iv4:sub(5,9), secinfo)
  check("build_ctr_iv(4B mic) padding", iv4:sub(10,16), string.rep("\0", 7))

  -- ── Pairwise key derivation ──
  -- info = "UMSH-UNICAST-V3" ‖ min(PK_A, PK_B) ‖ max(PK_A, PK_B); the
  -- expected keys come from the Rust derive_pairwise_keys.
  local SHARED_SECRET = from_hex(
    "5ADD834FC109FAD52F041C5AF84A7966526D364D1895AFFCD794E044F3A9DB14")
  local PUB_A, PUB_B = from_hex(NODE_A_PUB), from_hex(NODE_B_PUB)
  local pw = crypto.derive_pairwise_keys(SHARED_SECRET, PUB_A, PUB_B)
  check("pairwise keys: k_mic",
        pw and pw.k_mic,
        from_hex("B9E54612293DBD060C0E4286096CA878ACC05E27409CDE2533359946EC674B86"))
  check("pairwise keys: k_enc",
        pw and pw.k_enc,
        from_hex("20C510CFFDFAE74960E662D15FFA32D4A13EA13DCCD98CC49BF4F762EB1388BB"))
  local pw_ba = crypto.derive_pairwise_keys(SHARED_SECRET, PUB_B, PUB_A)
  check("pairwise keys do not depend on argument order",
        pw_ba and pw_ba.k_mic .. pw_ba.k_enc, pw.k_mic .. pw.k_enc)
  -- Binding the keys is what tells a key from its negation, which share an
  -- X25519 key: flip A's sign bit and the same secret yields other keys.
  local neg_a = PUB_A:sub(1, 31) .. string.char(PUB_A:byte(32) ~ 0x80)
  check("pairwise keys bind the Ed25519 keys, not just the secret",
        crypto.derive_pairwise_keys(SHARED_SECRET, neg_a, PUB_B).k_mic ~= pw.k_mic, true)
  check("pairwise keys require both public keys",
        pcall(crypto.derive_pairwise_keys, SHARED_SECRET), false)

  -- ── AAD, one row per family (feed_aad in crates/umsh-core/src/packet.rs) ──
  -- The expected bytes are what the Rust feed_aad streams for the same
  -- packets. Operator Callsign (4) is static; the dissector hands build_aad
  -- only static options.
  local CALLSIGN_OPT = {{number = 4, value = from_hex("5BBB082C")}}
  check("AAD broadcast: FCF ‖ SRC ‖ options ‖ FFFF",
        crypto.build_aad(from_hex("C0"), CALLSIGN_OPT, {src = from_hex("ED54A5")}),
        from_hex("C0 ED54A5 0004 0004 5BBB082C FFFF"))
  check("AAD MAC ack: FCF ‖ FFFF",
        crypto.build_aad(from_hex("C8"), {}), from_hex("C8 FFFF"))
  check("AAD unicast (Example 3): FCF ‖ DST ‖ SRC ‖ SECINFO ‖ FFFF",
        crypto.build_aad(from_hex("D0"), {}, {dst = from_hex("6C28FD"),
          src = from_hex("ED54A5"), secinfo = from_hex("E00000002A")}),
        from_hex("D0 6C28FD ED54A5 E00000002A FFFF"))
  check("AAD unicast with a static option",
        crypto.build_aad(from_hex("D0"), CALLSIGN_OPT, {dst = from_hex("6C28FD"),
          src = from_hex("ED54A5"), secinfo = from_hex("E00000000B")}),
        from_hex("D0 6C28FD ED54A5 E00000000B 0004 0004 5BBB082C FFFF"))
  check("AAD unicast masks H (Example 7's D1)",
        crypto.build_aad(from_hex("D1"), {}, {dst = from_hex("6C28FD"),
          src = from_hex("ED54A5"), secinfo = from_hex("E00000000A")}),
        from_hex("D0 6C28FD ED54A5 E00000000A FFFF"))
  check("AAD multicast (Example 6): no SRC, E=0 or not",
        crypto.build_aad(from_hex("E0"), {}, {group = from_hex("B08D"),
          src = from_hex("ED54A5"), secinfo = from_hex("6000000003")}),
        from_hex("E0 B08D 6000000003 FFFF"))
  check("AAD multicast, full SRC and a static option",
        crypto.build_aad(from_hex("E4"), CALLSIGN_OPT, {group = from_hex("B08D"),
          secinfo = from_hex("600000000C")}),
        from_hex("E4 B08D 600000000C 0004 0004 5BBB082C FFFF"))
  check("AAD group unicast (Example 8): plaintext DST ‖ SRC after FFFF",
        crypto.build_aad(from_hex("F0"), {}, {group = from_hex("B08D"),
          secinfo = from_hex("E000000007"), dst = from_hex("6C28FD"),
          src = from_hex("ED54A5")}),
        from_hex("F0 B08D E000000007 FFFF 6C28FD ED54A5"))
  check("AAD group unicast, full SRC",
        crypto.build_aad(from_hex("F4"), {}, {group = from_hex("B08D"),
          secinfo = from_hex("E000000009"), dst = from_hex("6C28FD"), src = PUB_A}),
        from_hex("F4 B08D E000000009 FFFF 6C28FD") .. PUB_A)
  check("AAD group unicast refuses a missing address block",
        pcall(crypto.build_aad, from_hex("F0"), {}, {group = from_hex("B08D"),
          secinfo = from_hex("E000000007")}), false)

  -- ── Example 3: encrypted unicast verify+decrypt ──
  -- FCF=D0, DST=6C28FD, SRC=ED54A5, SCF=E0 (enc, 16B MIC, no salt), FC=42
  -- Plaintext should be "Hello" = 48 65 6C 6C 6F
  local fcf_byte  = from_hex("D0")
  local dst_bytes = from_hex("6C28FD")
  local src_bytes = from_hex("ED54A5")
  local secinfo_e3 = from_hex(("E000000 02A"):gsub("%s",""))
  local body_e3   = from_hex("8B6067EB6C")
  local mic_e3    = from_hex("F6D239C9051241ED8CA4C2D8891A3458")

  local pkt_e3 = {
    fcf_byte         = fcf_byte,
    static_opts      = {},
    aad_fields       = {dst = dst_bytes, src = src_bytes},
    secinfo_raw      = secinfo_e3,
    body_bytes       = body_e3,
    mic_bytes        = mic_e3,
    is_encrypted     = true,
  }
  local plain_e3, status_e3 = crypto.verify_and_decrypt(pw, pkt_e3)
  check("Example3 MIC OK",         status_e3, "ok")
  check("Example3 plaintext=Hello", plain_e3, "Hello")

  -- ── Example 6: authenticated multicast (E=0) verify ──
  -- FCF=E0, GROUP=B08D, SCF=60 (E=0, 16B MIC), FC=3, SRC=ED54A5
  -- Payload=03 48656C6C6F, MIC=140E9E5253A73FA6583C0C94C15EEA9F
  -- S2 is SRC ‖ PAYLOAD: the cleartext SRC is protected, not associated.
  local fcf_e6    = from_hex("E0")
  local hint_e6   = from_hex("B08D")
  local src_e6    = from_hex("ED54A5")
  local secinfo_e6 = from_hex(("60 00000003"):gsub("%s",""))
  local body_e6   = src_e6 .. from_hex("0348656C6C6F")
  local mic_e6    = from_hex("140E9E5253A73FA6583C0C94C15EEA9F")

  local pkt_e6 = {
    fcf_byte         = fcf_e6,
    static_opts      = {},
    aad_fields       = {group = hint_e6},
    secinfo_raw      = secinfo_e6,
    body_bytes       = body_e6,
    mic_bytes        = mic_e6,
    is_encrypted     = false,
  }
  local plain_e6, status_e6 = crypto.verify_and_decrypt(dk, pkt_e6)
  check("Example6 MIC OK",    status_e6, "ok")
  check("Example6 body returned", plain_e6, body_e6)  -- unencrypted, body returned as-is
  local pkt_e6_old = {}
  for k, v in pairs(pkt_e6) do pkt_e6_old[k] = v end
  pkt_e6_old.body_bytes = from_hex("0348656C6C6F")
  check("Example6 fails with SRC left out of S2",
        select(2, crypto.verify_and_decrypt(dk, pkt_e6_old)), "mic_mismatch")

  -- An authenticated multicast with a full SRC and a static option, sealed
  -- by the Rust implementation: FC 12, Operator Callsign N0CALL.
  local pkt_mfull = {
    fcf_byte     = from_hex("E4"),
    static_opts  = CALLSIGN_OPT,
    aad_fields   = {group = hint_e6},
    secinfo_raw  = from_hex("600000000C"),
    body_bytes   = PUB_A .. from_hex("0348656C6C6F"),
    mic_bytes    = from_hex("3B8AE10181552D7A11934D0953513121"),
    is_encrypted = false,
  }
  check("multicast with full SRC and callsign MIC OK",
        select(2, crypto.verify_and_decrypt(dk, pkt_mfull)), "ok")

  -- ── Example 5: encrypted multicast (E=1) ──
  -- FCF=E0, GROUP=B08D, SCF=E0, FC=5
  -- body=D44BB60E346DE5F4 (encrypted SRC+payload), MIC=F3C48B8F96EAA1EFF61947E849771670
  local fcf_e5    = from_hex("E0")
  local secinfo_e5 = from_hex("E000000005")
  local body_e5   = from_hex("D44BB60E346DE5F4")
  local mic_e5    = from_hex("F3C48B8F96EAA1EFF61947E849771670")

  local pkt_e5 = {
    fcf_byte         = fcf_e5,
    static_opts      = {},
    aad_fields       = {group = hint_e6},   -- same hint B08D
    secinfo_raw      = secinfo_e5,
    body_bytes       = body_e5,
    mic_bytes        = mic_e5,
    is_encrypted     = true,
  }
  local plain_e5, status_e5 = crypto.verify_and_decrypt(dk, pkt_e5)
  check("Example5 MIC OK", status_e5, "ok")
  -- Decrypted = SRC_hint(3) + "Hello"(5) = 8 bytes
  check("Example5 decrypted len=8", plain_e5 and #plain_e5, 8)
  check("Example5 decrypted SRC=ED54A5",
        plain_e5 and plain_e5:sub(1,3), from_hex("ED54A5"))
  check("Example5 decrypted payload=Hello",
        plain_e5 and plain_e5:sub(4), "Hello")

  -- ── Examples 12–14: signed frames ──
  -- With D set, the MIC's S2 ends with the 64-byte signature, and with E set
  -- the signature is encrypted along with the rest. The signature input is
  -- "UMSH-SIG" ‖ AAD ‖ [group ID] ‖ S2 without the signature;
  -- the dissector does not verify it, but its pieces are the dissector's own
  -- AAD and HKDF, so they are pinned here against the spec's bytes.
  local SIG_E12 = from_hex(
    "6460E736CF316BB32F438CA281DE0DE02C3BBEB7A6CB195A5C6055BD46A9F5E7"
    .. "532C96AEF7CCE806C7F4FC462CD9B861CC60D44765F66E4E3A5DDB10913D6D05")
  local pkt_e12 = {
    fcf_byte     = from_hex("E4"),
    static_opts  = {},
    aad_fields   = {group = hint_e6},
    secinfo_raw  = from_hex("680000000C"),
    body_bytes   = PUB_A .. from_hex("034865 6C70") .. SIG_E12,
    mic_bytes    = from_hex("59967A9D75D9FCDCAA9FAD4C503B2E47"),
    is_encrypted = false,
  }
  local plain_e12, status_e12 = crypto.verify_and_decrypt(dk, pkt_e12)
  check("Example12 MIC OK, the signature in S2", status_e12, "ok")
  check("Example12 S2 returned as-is", plain_e12, pkt_e12.body_bytes)
  local pkt_e12_bare = {}
  for k, v in pairs(pkt_e12) do pkt_e12_bare[k] = v end
  pkt_e12_bare.body_bytes = PUB_A .. from_hex("0348656C70")
  check("Example12 fails with the signature left out of S2",
        select(2, crypto.verify_and_decrypt(dk, pkt_e12_bare)), "mic_mismatch")

  local GROUP_ID = from_hex(
    "B08DB3C1400A1C11F1D1464DD6BA945FD0372DDD38CA63A184D36FD111FEBA40")
  check("group ID: the group hint's derivation at 32 bytes",
        crypto.hkdf(group_key_bytes, "UMSH-CHAN-ID", "", 32), GROUP_ID)
  check("Example12 signature input",
        "UMSH-SIG" .. crypto.build_aad(pkt_e12.fcf_byte, {},
          {group = hint_e6, secinfo = pkt_e12.secinfo_raw})
        .. GROUP_ID .. PUB_A .. from_hex("0348656C70"),
        from_hex([[
          55 4D 53 48 2D 53 49 47 E4 B0 8D 68 00 00 00 0C
          FF FF B0 8D B3 C1 40 0A 1C 11 F1 D1 46 4D D6 BA
          94 5F D0 37 2D DD 38 CA 63 A1 84 D3 6F D1 11 FE
          BA 40 ED 54 A5 9F B1 AC 3A 51 23 93 51 36 29 41
          B8 68 E8 5A 60 E3 D7 B2 48 5D 82 88 21 DC 7A 69
          C2 79 03 48 65 6C 70]]))

  local pkt_e13 = {
    fcf_byte     = from_hex("E0"),
    static_opts  = {},
    aad_fields   = {group = hint_e6},
    secinfo_raw  = from_hex("E80000000D"),
    body_bytes   = from_hex(
      "692E617921A20842BF2E1CD86F88A14AE7EF44BCDF1134EC856F930639960C99"
      .. "D670798708EAA80E61BADA28E2B2A85897D59CC28A1233DB1B211853855ECE11"
      .. "0079F36C991C2410"),
    mic_bytes    = from_hex("02BB9A22FEF41A6E919D347241AA42B9"),
    is_encrypted = true,
  }
  local plain_e13, status_e13 = crypto.verify_and_decrypt(dk, pkt_e13)
  check("Example13 MIC OK", status_e13, "ok")
  check("Example13 decrypts SRC ‖ Hello ‖ SIG",
        plain_e13 and #plain_e13, 3 + 5 + 64)
  check("Example13 decrypted SRC and payload",
        plain_e13 and plain_e13:sub(1, 8), from_hex("ED54A5") .. "Hello")
  check("Example13 signature input",
        "UMSH-SIG" .. crypto.build_aad(pkt_e13.fcf_byte, {},
          {group = hint_e6, secinfo = pkt_e13.secinfo_raw})
        .. GROUP_ID .. (plain_e13 and plain_e13:sub(1, 8) or ""),
        from_hex([[
          55 4D 53 48 2D 53 49 47 E0 B0 8D E8 00 00 00 0D
          FF FF B0 8D B3 C1 40 0A 1C 11 F1 D1 46 4D D6 BA
          94 5F D0 37 2D DD 38 CA 63 A1 84 D3 6F D1 11 FE
          BA 40 ED 54 A5 48 65 6C 6C 6F]]))

  -- A broadcast has no MIC; its AAD, the signature input's middle, carries
  -- option 0 with the signature zeroed.
  local sig_opt = {{number = 0, value = from_hex("0000000E") .. string.rep("\0", 64)}}
  check("Example14 signature input",
        "UMSH-SIG" .. crypto.build_aad(from_hex("C4"), sig_opt, {src = PUB_A}) .. "Hi",
        from_hex([[
          55 4D 53 48 2D 53 49 47 C4 ED 54 A5 9F B1 AC 3A
          51 23 93 51 36 29 41 B8 68 E8 5A 60 E3 D7 B2 48
          5D 82 88 21 DC 7A 69 C2 79 00 00 00 44 00 00 00
          0E 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 FF FF 48 69]]))

  -- ── NIST SP 800-38A AES-256-CTR test vectors (Section F.5.5/F.5.6) ──
  -- Non-zero IV—this is what broke under GcryptCipher:setctr().
  local nist_key = from_hex(
    "603deb1015ca71be2b73aef0857d7781"
 .. "1f352c073b6108d72d9810a30914dff4")
  local nist_iv  = from_hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")

  -- Verify AES-ECB primitive first: ECB(key, iv_block) = first keystream block
  local ecb_out = crypto.aes_ecb(nist_key, nist_iv)
  check("NIST AES-ECB(key, ctr0)",
        ecb_out, from_hex("0bdf7df1591716335e9a8b15c860c502"))

  -- Single-block CTR encrypt (plaintext → ciphertext)
  local nist_pt1 = from_hex("6bc1bee22e409f96e93d7e117393172a")
  local nist_ct1 = crypto.aes_ctr(nist_key, nist_iv, nist_pt1)
  check("NIST AES-CTR block 1 encrypt",
        nist_ct1, from_hex("601ec313775789a5b7a7f504bbf3d228"))

  -- Single-block CTR decrypt (ciphertext → plaintext)
  local nist_dec1 = crypto.aes_ctr(nist_key, nist_iv, from_hex("601ec313775789a5b7a7f504bbf3d228"))
  check("NIST AES-CTR block 1 decrypt",
        nist_dec1, nist_pt1)

  -- Multi-block (4 blocks = 64 bytes)—tests counter increment across blocks
  local nist_pt_all = from_hex(
    "6bc1bee22e409f96e93d7e117393172a"
 .. "ae2d8a571e03ac9c9eb76fac45af8e51"
 .. "30c81c46a35ce411e5fbc1191a0a52ef"
 .. "f69f2445df4f9b17ad2b417be66c3710")
  local nist_ct_all = from_hex(
    "601ec313775789a5b7a7f504bbf3d228"
 .. "f443e3ca4d62b59aca84e990cacaf5c5"
 .. "2b0930daa23de94ce87017ba2d84988d"
 .. "dfc9c58db67aada613c2dd08457941a6")
  local ctr_enc = crypto.aes_ctr(nist_key, nist_iv, nist_pt_all)
  check("NIST AES-CTR 4-block encrypt", ctr_enc, nist_ct_all)
  local ctr_dec = crypto.aes_ctr(nist_key, nist_iv, nist_ct_all)
  check("NIST AES-CTR 4-block decrypt", ctr_dec, nist_pt_all)

  -- ── NIST SP 800-38B AES-256 CMAC example vectors ──
  local cmac_key = nist_key
  -- Mlen = 0: empty message
  local cmac_empty = crypto.aes_cmac(cmac_key, {""})
  check("NIST CMAC-AES256 example 1 (empty)",
        cmac_empty, from_hex("028962f61b7bf89efc6b551f4667d983"))
  -- Mlen = 512: 64-byte message
  local cmac_m64 = from_hex(
    "6bc1bee22e409f96e93d7e117393172a"
 .. "ae2d8a571e03ac9c9eb76fac45af8e51"
 .. "30c81c46a35ce411e5fbc1191a0a52ef"
 .. "f69f2445df4f9b17ad2b417be66c3710")
  local cmac_64 = crypto.aes_cmac(cmac_key, {cmac_m64})
  check("NIST CMAC-AES256 example 4 (64B)",
        cmac_64, from_hex("e1992190549f6ed5696a2c056c315410"))

  -- ── S2V (RFC 5297 §2.4) structural checks ──
  -- With the AES-256 backend the RFC's own AES-128 appendix vectors
  -- cannot run here; the Example 3/5/6 decrypts above pin s2v against
  -- golden packet bytes that the Rust side cross-checks byte-for-byte
  -- against the RustCrypto aes-siv crate (AEAD_AES_SIV_CMAC_512).
  local s2v_empty = crypto.s2v(cmac_key, {}, "")
  check("s2v: empty-string component yields a 16-byte tag", #s2v_empty, 16)
  local s2v_ad = crypto.s2v(cmac_key, {"header"}, "payload longer than a block....")
  check("s2v: tag is 16 bytes", #s2v_ad, 16)
  check("s2v: AD changes the tag",
        s2v_ad ~= crypto.s2v(cmac_key, {"tampered"}, "payload longer than a block...."),
        true)

  -- ── MAC ack tag, answering Example 4's request ──
  -- The request's 16-byte MIC is its whole S2V output V, so the acks below
  -- need nothing beyond the published packet and the pairwise keys. The
  -- tags are the spec's: Examples 10 and 11 in test-vectors.md.
  local pkt_e4 = {
    fcf_byte         = from_hex("DC"),
    static_opts      = {},
    aad_fields       = {dst = from_hex("6C28FD"), src = PUB_A},
    secinfo_raw      = from_hex("E000000001"),
    body_bytes       = from_hex("4CA9EB"),
    mic_bytes        = from_hex("FEA5FD447A2FE0FFD557B54EE6E89181"),
    is_encrypted     = true,
  }
  local plain_e4, status_e4, v_e4 = crypto.verify_and_decrypt(pw, pkt_e4)
  check("Example4 MIC OK",          status_e4, "ok")
  check("Example4 plaintext=hey",   plain_e4, "hey")
  check("Example4 V is its 16-byte MIC", v_e4, pkt_e4.mic_bytes)

  -- The ack AAD is the FCF with H cleared, then the static options, then
  -- FF FF; there is no DST, SRC, or SECINFO.
  local UACK_FCF = from_hex("C8")
  local CALLSIGN = {{number = options.OPT_OP_CALLSIGN, value = from_hex("5BBB082C")}}
  check("operator callsign value reads N0CALL",
        options.decode_arnce(CALLSIGN[1].value), "N0CALL")
  check("ack AAD with no static option is the FCF and terminator",
        crypto.build_aad(UACK_FCF, {}), from_hex("C8 FFFF"))
  check("ack AAD masks H",
        crypto.build_aad(from_hex("C9"), {}), from_hex("C8 FFFF"))
  check("ack AAD carries static options as TLVs",
        crypto.build_aad(UACK_FCF, CALLSIGN), from_hex("C8 0004 0004 5BBB082C FFFF"))

  local MIC_TAG          = from_hex("16616CD1")  -- Example 10
  local MIC_TAG_CALLSIGN = from_hex("15B256E4")  -- Example 11
  check("ack tag, no static option (Example 10)",
        crypto.ack_tag_mic(pw.k_mic, UACK_FCF, {}, v_e4), MIC_TAG)
  check("ack tag, operator callsign (Example 11)",
        crypto.ack_tag_mic(pw.k_mic, UACK_FCF, CALLSIGN, v_e4), MIC_TAG_CALLSIGN)
  check("the AES-ECB legacy tag is gone", crypto.legacy_ack_tag, nil)

  local function verify(opts, tag)
    return crypto.verify_mac_ack(pw, v_e4, UACK_FCF, opts, tag)
  end
  check("callsign + its tag verifies",          verify(CALLSIGN, MIC_TAG_CALLSIGN), true)
  check("bare ack verifies",                    verify({}, MIC_TAG), true)
  check("callsign + the bare tag is rejected",  verify(CALLSIGN, MIC_TAG), false)
  check("tampered callsign is rejected",
        verify({{number = 4, value = from_hex("5BBB082D")}}, MIC_TAG_CALLSIGN), false)
  check("H set on the ack still verifies",
        crypto.verify_mac_ack(pw, v_e4, from_hex("C9"), CALLSIGN, MIC_TAG_CALLSIGN), true)

  -- ── Ed25519 → X25519 conversion and ECDH (intermediate test vectors) ──
  local NODE_A_SEED = from_hex(
    "1112131415161718191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F30")
  local NODE_A_PUB_BYTES = from_hex(NODE_A_PUB)
  local NODE_B_PUB_BYTES = from_hex(NODE_B_PUB)

  -- Step 1: seed → X25519 scalar (SHA-512, take first 32 bytes, clamp)
  local ok_x, x25519_scalar = pcall(crypto.ed25519_seed_to_x25519_scalar, NODE_A_SEED)
  if ok_x and x25519_scalar then
    check("X25519 scalar from seed",
          x25519_scalar,
          from_hex("704699DC8006747306EBB5B84383B885056F9335D18790AC82CAA132BDE7E14B"))
  else
    io.write("  SKIP  X25519 scalar (error: " .. tostring(x25519_scalar) .. ")\n")
  end

  -- Step 2: Ed25519 pubkey → X25519 pubkey via birational map u=(1+y)/(1-y)
  local ok_a, x25519_pub_a = pcall(crypto.ed25519_pub_to_x25519_pub, NODE_A_PUB_BYTES)
  if ok_a and x25519_pub_a then
    check("Node A Ed25519→X25519 pub",
          x25519_pub_a,
          from_hex("C2317931C46F852F8FA27414BDCB38427BC0F64403FC91625970AE5E90BB4C47"))
  else
    io.write("  SKIP  Node A Ed25519→X25519 (error: " .. tostring(x25519_pub_a) .. ")\n")
  end

  local ok_b, x25519_pub_b = pcall(crypto.ed25519_pub_to_x25519_pub, NODE_B_PUB_BYTES)
  if ok_b and x25519_pub_b then
    check("Node B Ed25519→X25519 pub",
          x25519_pub_b,
          from_hex("EFD41284A068945CFEB2AF55C3387B20D5D64DFD50F5A610FF02E74DDF5D315C"))
  else
    io.write("  SKIP  Node B Ed25519→X25519 (error: " .. tostring(x25519_pub_b) .. ")\n")
  end

  -- Step 3: X25519 DH → shared secret
  if ok_x and x25519_scalar and ok_b and x25519_pub_b then
    local ok_s, ss = pcall(crypto.x25519, x25519_scalar, x25519_pub_b)
    if ok_s and ss then
      check("ECDH shared secret",
            ss, from_hex("5ADD834FC109FAD52F041C5AF84A7966526D364D1895AFFCD794E044F3A9DB14"))
    else
      io.write("  SKIP  ECDH (x25519 error: " .. tostring(ss) .. ")\n")
    end
  else
    io.write("  SKIP  ECDH (missing scalar or peer pubkey)\n")
  end

  -- Step 4: X25519 pubkey from seed (scalar * basepoint) should match step 2
  if ok_x then
    local ok_xp, x25519_self = pcall(crypto.x25519_pubkey_from_seed, NODE_A_SEED)
    if ok_xp and x25519_self then
      check("X25519 pubkey from seed matches birational",
            x25519_self,
            from_hex("C2317931C46F852F8FA27414BDCB38427BC0F64403FC91625970AE5E90BB4C47"))
    else
      io.write("  SKIP  X25519 pubkey from seed (error: " .. tostring(x25519_self) .. ")\n")
    end
  end
end

-- ─────────────────────────────────────────────────────────────────────────────
-- Wireshark API stubs
--
-- app.lua and ulcp.lua build their output through Wireshark's dissection API,
-- so exercising them outside Wireshark means standing in for the parts they
-- touch: fields, tree items, expert info, and a byte range that can be
-- sliced. The stub records the text of every item added, which is what the
-- assertions below read.
-- ─────────────────────────────────────────────────────────────────────────────

-- Display bases and expert enums are only ever compared or stored, so a
-- table that answers any key with its own name is enough.
local function enum_table()
  return setmetatable({}, {__index = function(_, k) return k end})
end

base   = enum_table()
expert = {group = enum_table(), severity = enum_table()}

local function field_ctor(kind, size)
  return function(abbrev, name, disp, valuestring, mask)
    return {kind = kind, size = size, abbrev = abbrev, name = name,
            disp = disp, valuestring = valuestring, mask = mask}
  end
end

ProtoField = {
  uint8  = field_ctor("uint", 1), uint16 = field_ctor("uint", 2),
  uint24 = field_ctor("uint", 3), uint32 = field_ctor("uint", 4),
  int8   = field_ctor("int",  1), int16  = field_ctor("int",  2),
  int32  = field_ctor("int",  4),
  bytes  = field_ctor("bytes"),   string = field_ctor("string"),
  bool   = field_ctor("bool"),    none   = field_ctor("none"),
}

ProtoExpert = {new = function(abbrev, name) return {abbrev = abbrev, name = name} end}
Dissector   = {get = function() return nil end}

function Proto(abbrev, desc) return {abbrev = abbrev, name = desc} end

-- A byte range, callable to slice itself the way a Tvb or TvbRange is.
local Range = {}
Range.__index = Range

local function new_range(data) return setmetatable({data = data}, Range) end

Range.__call = function(self, off, len)
  if off == nil then return self end
  local avail = #self.data - off
  if off < 0 or avail < 0 then error("range offset out of bounds") end
  if len == nil then len = avail end
  if len < 0 or len > avail then error("range length out of bounds") end
  return new_range(self.data:sub(off + 1, off + len))
end

function Range:len()   return #self.data end
function Range:raw()   return self.data end
function Range:tvb()   return self end
function Range:bytes() return self end
function Range:uint()
  local v = 0
  for i = 1, #self.data do v = v * 256 + self.data:byte(i) end
  return v
end
function Range:le_uint()
  local v = 0
  for i = #self.data, 1, -1 do v = v * 256 + self.data:byte(i) end
  return v
end
local function signed(v, nbytes)
  local half = 1 << (nbytes * 8 - 1)
  return v >= half and v - (half * 2) or v
end
function Range:int()    return signed(self:uint(),    #self.data) end
function Range:le_int() return signed(self:le_uint(), #self.data) end

ByteArray = {
  new = function(hexstr)
    local raw = from_hex(hexstr)
    return {tvb = function(_, _name) return new_range(raw) end}
  end,
}

local tree_log = {}

local function mask_shift(mask)
  local n = 0
  while mask ~= 0 and (mask & 1) == 0 do mask = mask >> 1; n = n + 1 end
  return n
end

-- Render an item the way Wireshark's default formatting would: a value
-- string wins, a hex display base shows hex, and a field with no explicit
-- value takes it from the range it covers.
local function render(field, range, value, little_endian)
  local kind = field.kind
  if kind == nil then return field.name end  -- a Proto, not a field
  if value == nil and range then
    if kind == "uint" or kind == "bool" then
      value = little_endian and range:le_uint() or range:uint()
    elseif kind == "int" then
      value = little_endian and range:le_int() or range:int()
    elseif kind == "bytes" then
      value = hex(range:raw())
    elseif kind == "string" then
      value = range:raw()
    end
  end
  if field.mask and type(value) == "number" then
    value = (value & field.mask) >> mask_shift(field.mask)
  end
  if value == nil then return field.name end
  if type(value) == "number" then
    if field.valuestring and field.valuestring[value] then
      return string.format("%s: %s (%d)", field.name, field.valuestring[value], value)
    elseif field.disp == "HEX" then
      return string.format("%s: 0x%0" .. ((field.size or 1) * 2) .. "X",
                           field.name, value)
    end
  end
  return field.name .. ": " .. tostring(value)
end

local TreeItem = {}
TreeItem.__index = TreeItem

local function record(text)
  tree_log[#tree_log + 1] = text
  return setmetatable({index = #tree_log}, TreeItem)
end

local function add_item(field, a, b, little_endian)
  local range, value
  if getmetatable(a) == Range then range, value = a, b else value = a end
  return record(render(field, range, value, little_endian))
end

function TreeItem:add(field, a, b)    return add_item(field, a, b, false) end
function TreeItem:add_le(field, a, b) return add_item(field, a, b, true)  end
function TreeItem:set_text(text)      tree_log[self.index] = text; return self end
function TreeItem:append_text(text)
  tree_log[self.index] = tree_log[self.index] .. text
  return self
end
function TreeItem:add_proto_expert_info(e, message)
  tree_log[#tree_log + 1] = "EXPERT: " .. tostring(message or (e and e.name))
  return self
end

local function new_pinfo()
  local info = {text = ""}
  function info:append(s)  self.text = self.text .. s end
  function info:prepend(s) self.text = s .. self.text end
  function info:set(s)     self.text = s end
  return {cols = {protocol = "", info = info}}
end

-- ─────────────────────────────────────────────────────────────────────────────
-- Node Management payloads (docs/protocol-legacy/src/app-node-management.md)
--
-- [TOKEN:2][OPTIONS][0xFF][FRAME]: direction is the payload type, 8 for a
-- request and 9 for a response, and exactly one unprefixed ULCP frame runs
-- to the end of the payload.
-- ─────────────────────────────────────────────────────────────────────────────
section("Node Management")

local app = require("app")

-- Dissect a whole payload, type byte included, and return what the tree,
-- the columns, and the violation sink ended up holding. `extra` sets any
-- further context the packet would hand the app layer.
local function dissect_payload(payload_hex, pkt_type, ack_mic, extra)
  tree_log = {}
  local violations = {}
  local pinfo = new_pinfo()
  local root  = record("Frame")
  local ctx   = {
    pkt_type = pkt_type or 2,  -- unicast unless the test says otherwise
    full_src = true,
    ack_mic  = ack_mic,        -- the header's Ack MIC option, when it has one
    flag     = function(_tree, _range, text) violations[#violations + 1] = text end,
  }
  for k, v in pairs(extra or {}) do ctx[k] = v end
  app.dissect(from_hex(payload_hex), root, pinfo, nil, nil, ctx)
  return {
    items      = tree_log,
    info       = pinfo.cols.info.text,
    protocol   = pinfo.cols.protocol,
    violations = violations,
  }
end

local function has(result, text)
  for _, item in ipairs(result.items) do
    if item:find(text, 1, true) then return true end
  end
  return false
end

-- A request carrying CMD_PROP_MULTI_GET of PROP_CAPS and PROP_DEV_NAME.
local req = dissect_payload("08 1234 FF 8015 05 44")
check("request names its payload type",  has(req, "Node Management Request"), true)
check("request sets the protocol column", req.protocol, "UMSH-NM")
check("request info line",
      req.info, " Node Mgmt: request (token 0x1234)")
check("request token",                   has(req, "Token: 0x1234"), true)
check("no FLAGS byte is parsed",         has(req, "Flags"), false)
check("embedded frame decodes",
      has(req, "Command: CMD_PROP_MULTI_GET (21)"), true)
check("multi-get first key",             has(req, "Property: PROP_CAPS (5)"), true)
check("multi-get second key",            has(req, "Property: PROP_DEV_NAME (68)"), true)
check("clean request has no violations", #req.violations, 0)

-- The limits on the device's own interface, and the capability that
-- grants them.
local limits = dissect_payload("08 1234 FF 8015 AB26 AC26")
check("limits level key",  has(limits, "Property: PROP_LIMITS (4907)"), true)
check("limits PIN key",    has(limits, "Property: PROP_LIMITS_PIN (4908)"), true)
local caps = dissect_payload("09 1234 FF 8006 05 40")
check("limits capability", has(caps, "Capability: CAP_LIMITS (64)"), true)

-- The response to it: CMD_PROP_ARE with one entry per property.
local resp = dissect_payload("09 1234 FF 8017 020541 034468 69")
check("response names its payload type", has(resp, "Node Management Response"), true)
check("response info line",
      resp.info, " Node Mgmt: response (token 0x1234)")
check("response frame decodes",   has(resp, "Command: CMD_PROP_ARE (23)"), true)
check("first entry",  has(resp, "Entry 1: PROP_CAPS (1 byte value)"), true)
check("second entry", has(resp, "Entry 2: PROP_DEV_NAME (2 byte value)"), true)
check("clean response has no violations", #resp.violations, 0)

-- The frame runs to the end of the payload, so a length prefix would be
-- read as part of the frame—here as a header with the wrong flag bits.
local prefixed = dissect_payload("08 1234 FF 03 800205")
check("a length-prefixed frame no longer parses",
      has(prefixed, "EXPERT: invalid ULCP header flag/reserved bits"), true)

-- Cursor and remaining options on a continued read.
local cursored = dissect_payload("09 1234 14AABBCCDD 1140 FF 800605")
check("cursor option",    has(cursored, "Cursor: AABBCCDD"), true)
check("remaining option", has(cursored, "Remaining: 64"), true)
check("options carry no violations", #cursored.violations, 0)

-- Correlation is by token, so the frame's TID has to be zero.
local tid = dissect_payload("08 0001 FF 830205")
check("non-zero TID is flagged", #tid.violations, 1)
check("non-zero TID names the rule",
      tid.violations[1] and tid.violations[1]:find("TID bits set to zero", 1, true) ~= nil,
      true)

-- The payload type fixes the direction, so a command going the other way
-- is one the receiver cannot act on.
local backwards = dissect_payload("08 0001 FF 800605")
check("Device→Host command in a request is flagged", #backwards.violations, 1)
check("the flagged command is named",
      backwards.violations[1] and
        backwards.violations[1]:find("CMD_PROP_IS", 1, true) ~= nil,
      true)

-- The session commands concern a local link's session, so none may ride
-- this binding in either direction—the direction tables alone would only
-- catch half of them.
for _, frame in ipairs({{"8018 00", "CMD_SESSION_DID_END"},
                        {"811C", "CMD_SESSION_START"},
                        {"811D", "CMD_SESSION_DID_START"}}) do
  for _, case in ipairs({{"08", "request"}, {"09", "response"}}) do
    local local_only = dissect_payload(case[1] .. " 0001 FF " .. frame[1])
    check(frame[2] .. " in a " .. case[2] .. " is flagged",
          #local_only.violations >= 1, true)
    local named = false
    for _, violation in ipairs(local_only.violations) do
      if violation:find("concerns the local session", 1, true) then named = true end
    end
    check("the " .. case[2] .. " violation names the local session", named, true)
  end
end

-- Raw bus access rides the binding in both directions: a transfer with a
-- register write followed by a read, and the result that answers it. The
-- binding keeps the frame's own info line off the column, so that is
-- checked through the frame dissector directly.
local ulcp = require("ulcp")
local function frame_info(frame_hex)
  tree_log = {}
  return ulcp.dissect_frame(new_range(from_hex(frame_hex)), new_pinfo(), record("Frame"),
                            "Host → Device")
end
local xfer = dissect_payload("08 1234 FF 8019 0055 000108 0102")
check("I2C transfer decodes",       has(xfer, "Command: CMD_I2C_TRANSFER (25)"), true)
check("I2C transfer bus",           has(xfer, "I2C Bus: 0"), true)
check("I2C transfer address",       has(xfer, "I2C Address: 0x55"), true)
check("I2C transfer write op",      has(xfer, "Operation 1: write 1 octets"), true)
check("I2C transfer write data",    has(xfer, "Data: 08"), true)
check("I2C transfer read op",       has(xfer, "Operation 2: read 2 octets"), true)
check("I2C transfer info line",
      frame_info("8019 0055 000108 0102"),
      "Host → Device CMD_I2C_TRANSFER TID=0 bus 0 addr 0x55 (2 ops, 1 written, 2 read)")
check("clean I2C transfer has no violations", #xfer.violations, 0)

local result = dissect_payload("09 1234 FF 801A 3412")
check("I2C result decodes",         has(result, "Command: CMD_I2C_RESULT (26)"), true)
check("I2C result data",            has(result, "I2C Result: 3412"), true)
check("I2C result info line",
      frame_info("801A 3412"), "Host → Device CMD_I2C_RESULT TID=0 (2 octets)")
check("clean I2C result has no violations", #result.violations, 0)

-- A scan of the default range names it; an explicit range is shown.
local scan = dissect_payload("08 1234 FF 801B 00")
check("I2C scan decodes",           has(scan, "Command: CMD_I2C_SCAN (27)"), true)
check("I2C scan default range",
      frame_info("801B 00"), "Host → Device CMD_I2C_SCAN TID=0 bus 0 0x08..0x77")
local ranged = dissect_payload("08 1234 FF 801B 00 5057")
check("I2C scan first address",     has(ranged, "First Address: 0x50"), true)
check("I2C scan last address",      has(ranged, "Last Address: 0x57"), true)
check("I2C scan explicit range",
      frame_info("801B 00 5057"), "Host → Device CMD_I2C_SCAN TID=0 bus 0 0x50..0x57")

-- A zero-length operation and an operation of unknown kind are flagged.
local bad_op = dissect_payload("08 1234 FF 8019 0055 0100 0201")
check("zero-length operation is malformed",
      has(bad_op, "EXPERT: zero-length operation"), true)
check("unknown operation kind is malformed",
      has(bad_op, "EXPERT: unknown operation kind"), true)

-- The result only ever answers; one in a request is going the wrong way.
local wrong_way = dissect_payload("08 0001 FF 801A 00")
check("CMD_I2C_RESULT in a request is flagged", #wrong_way.violations, 1)
check("the wrong-way result is named",
      wrong_way.violations[1] and
        wrong_way.violations[1]:find("CMD_I2C_RESULT", 1, true) ~= nil,
      true)

-- On its own binding it is an ordinary frame, and the reason is named.
local notice = dissect_payload("08 0001 FF 8018 01")
check("the reason is decoded",
      has(notice, "Session End Reason: owed frame discarded (1)"), true)

-- Node messaging: a send names its kind, flags, and options; a receipt its
-- sender, flags, and measurements.
local node_send = dissect_payload("08 0001 FF 8009 72 0300 03FF68 0104 020103 03021022")
check("node message send stream",   has(node_send, "Stream: STR_NODE_MSG (114)"), true)
check("node message payload type",  has(node_send, "Payload Type: 3"), true)
check("node message send kind",     has(node_send, "Kind: broadcast (1)"), true)
check("node message signed",        has(node_send, "Signed: 1"), true)
check("node message flood hops",    has(node_send, "TX_OPT_FLOOD_HOPS = 3"), true)
check("node message route",         has(node_send, "TX_OPT_SOURCE_ROUTE = 1 hints"), true)
check("clean node message send has no violations", #node_send.violations, 0)

local node_recv = dissect_payload("09 0001 FF 800A 72 0200 8001 0118 AABBCC 020150 03030102")
check("node message receipt kind",  has(node_recv, "Kind: broadcast (1)"), true)
check("node message source hint",   has(node_recv, "Source: AABBCC"), true)
check("node message redelivered",   has(node_recv, "Redelivered: 1"), true)
check("node message gap",           has(node_recv, "Gap: 1"), true)
check("node message rssi",          has(node_recv, "RX_OPT_RSSI = -80 dBm"), true)
check("node message trace",         has(node_recv, "RX_OPT_TRACE = 1 hints"), true)
check("clean node message receipt has no violations", #node_recv.violations, 0)

-- A payload that stops at the end-of-options marker carries no frame.
local no_frame = dissect_payload("08 0001 FF")
check("missing frame is flagged", #no_frame.violations, 1)
check("missing frame names the rule",
      no_frame.violations[1] and
        no_frame.violations[1]:find("one ULCP frame", 1, true) ~= nil,
      true)

-- An entry claiming more bytes than the frame holds. The list is broken,
-- not empty, so it is reported once and not also as carrying nothing.
local overrun = dissect_payload("08 0001 FF 8016 05 0541")
check("over-long entry is flagged",
      has(overrun, "EXPERT: entry length exceeds frame"), true)
check("a broken entry list is not also called empty",
      has(overrun, "carries no entries"), false)

-- A multi-set with nothing to set, on the other hand, is empty.
local empty = dissect_payload("08 0001 FF 8016")
check("empty entry list is flagged",
      has(empty, "EXPERT: CMD_PROP_MULTI_SET carries no entries"), true)
local empty_get = dissect_payload("08 0001 FF 8015")
check("empty key list is flagged",
      has(empty_get, "EXPERT: CMD_PROP_MULTI_GET carries no property keys"), true)

-- CMD_ANNOUNCE over the same binding: the multi-set entry grammar
-- carrying the command's own options. An administrator can ask a node to
-- introduce itself.
local announce = dissect_payload(
  "08 1234 FF 8013 020101 020205 1104 AABBCCDDEEFF00112233445566778899")
check("announce decodes", has(announce, "Command: CMD_ANNOUNCE (19)"), true)
check("kind option",  has(announce, "Option 1: ANNOUNCE_KIND = beacon"), true)
check("hops option",  has(announce, "Option 2: ANNOUNCE_FLOOD_HOPS = 5"), true)
check("group option",
      has(announce, "Option 3: ANNOUNCE_GROUP = 16 octets"), true)
check("the short group ID itself is carried",
      has(announce, "Property Value: AABBCCDDEEFF00112233445566778899"), true)
check("a well-formed announce has no violations", #announce.violations, 0)

-- No options at all is the command's default, not an empty list to
-- complain about.
local bare = dissect_payload("08 1234 FF 8013")
check("a bare announce decodes", has(bare, "Command: CMD_ANNOUNCE (19)"), true)
check("a bare announce has no violations", #bare.violations, 0)

-- Device→Host is the wrong way for it.
local wrong_way = dissect_payload("09 1234 FF 8013")
check("CMD_ANNOUNCE in a response is flagged", #wrong_way.violations, 1)

-- Both directions ride unicast only.
local mcast = dissect_payload("09 1234 FF 800605", 4)
check("a response must not be multicast", #mcast.violations, 1)
check("the multicast rule names the payload type",
      mcast.violations[1] and
        mcast.violations[1]:find("Node Management Response payload must not", 1, true) ~= nil,
      true)

-- ─────────────────────────────────────────────────────────────────────────────
-- Meet payloads (docs/protocol-legacy/src/app-meet.md)
--
-- [VERSION][KIND][BODY]: exact body lengths, a Hello on broadcast and every
-- other kind on unicast, and an Identity's signature either absent or exactly
-- 64 bytes after the end-of-options marker.
-- ─────────────────────────────────────────────────────────────────────────────
section("Meet")

-- test-vectors.md Example 9: a Hello from a T-LoRa Pager.
local hello = dissect_payload("0A 01 00 0009", 0)
check("hello names its payload type", has(hello, "Meet"), true)
check("hello sets the protocol column", hello.protocol, "UMSH-MEET")
check("hello info line", hello.info, " Meet: Hello (model 9)")
check("clean hello has no violations", #hello.violations, 0)

check("a hello on unicast is flagged",
      #dissect_payload("0A 01 00 0009", 2).violations, 1)
check("a request on broadcast is flagged",
      #dissect_payload("0A 01 01" .. string.rep("00", 32), 0).violations, 1)
check("a trailing byte is flagged",
      #dissect_payload("0A 01 00 0009 00", 0).violations, 1)
check("a short accept is flagged",
      #dissect_payload("0A 01 02" .. string.rep("00", 15)).violations, 1)
check("a newer version is not flagged",
      #dissect_payload("0A 02 00 0009", 0).violations, 0)
check("an undefined kind is flagged",
      #dissect_payload("0A 01 06").violations, 1)

local ended = dissect_payload("0A 01 05 01")
check("end info line", ended.info, " Meet: End (Busy)")
check("clean end has no violations", #ended.violations, 0)

-- Role Chat, caps TEXT_MESSAGES, name "Ben".
local key      = string.rep("AB", 32)
local identity = "02 04 03 42656E"
local unsigned = dissect_payload("0A 01 04" .. key .. identity)
check("unsigned identity names the sender", unsigned.info, ' Meet: Identity: "Ben" Chat [TXT]')
check("unsigned identity has no violations", #unsigned.violations, 0)

local signed = dissect_payload("0A 01 04" .. key .. identity .. "FF" .. string.rep("11", 64))
check("signed identity is marked signed", signed.info:find("signed", 1, true) ~= nil, true)
check("signed identity has no violations", #signed.violations, 0)

check("a marker with nothing after it is flagged",
      #dissect_payload("0A 01 04" .. key .. identity .. "FF").violations, 1)
check("a short signature is flagged",
      #dissect_payload("0A 01 04" .. key .. identity .. "FF" .. string.rep("11", 63)).violations, 1)

-- ─────────────────────────────────────────────────────────────────────────────
-- Node Identity regions (docs/protocol-legacy/src/node-identity.md)
--
-- Option 4 is repeated: one region name per option, as UTF-8. The 2-octet
-- forwarding code is derived from the name rather than carried.
-- ─────────────────────────────────────────────────────────────────────────────
section("Node Identity regions")

-- A repeater forwarding for two named regions, one an airport code and one
-- a name with a space in it.
local ni_regions = dissect_payload(
  "01 01 01 43 534A43 0C 526F6775652056616C6C6579")
check("first region",  has(ni_regions, "Supported Region: SJC"), true)
check("second region", has(ni_regions, "Supported Region: Rogue Valley"), true)
check("clean regions carry no violations", #ni_regions.violations, 0)

-- The cap is on the octets, not the characters.
local ni_long = dissect_payload(
  "01 01 01 4D 0C 41414141414141414141414141414141414141414141414141")
check("an over-long region is flagged",
      ni_long.violations[1] and
        ni_long.violations[1]:find("1 to 24 octets", 1, true) ~= nil,
      true)

-- ─────────────────────────────────────────────────────────────────────────────
-- Peer Repeaters (docs/protocol-legacy/src/mac-commands.md)
--
-- Command 10 is a CoAP option block and nothing else; command 11 follows its
-- own option block with a list of entries, each an option list terminated by
-- its own 0xFF that the last entry may leave off.
-- ─────────────────────────────────────────────────────────────────────────────
section("Peer Repeaters")

-- A first ask: a nonce to correlate the answer with, no cursor to resume from.
local pr_req = dissect_payload("02 0A 02BEEF")
check("request names the command",
      has(pr_req, "Command: Peer Repeaters Req (10)"), true)
check("request info line carries the nonce",
      pr_req.info, " MAC Command: Peer Repeaters Req (nonce 0xBEEF)")
check("a cursorless request says nothing about resuming",
      pr_req.info:find("resuming", 1, true), nil)
check("a unicast request is not flagged", #pr_req.violations, 0)

-- The follow-up page: the same ask with the cursor the last answer gave back.
local pr_resume = dissect_payload("02 0A 02BEEF 13AABBCC")
check("request cursor",  has(pr_resume, "Cursor: AABBCC"), true)
check("a resumed request says so",
      pr_resume.info:find("resuming", 1, true) ~= nil, true)

-- One page holding the whole listing: Total, no cursor, one full entry.
local pr_resp = dissect_payload(
  "02 0B 02BEEF 2101 FF 03AABBCC 155269646765 125F08 1105 227853")
check("response names the command",
      has(pr_resp, "Command: Peer Repeaters Resp (11)"), true)
check("response reports the listing size", has(pr_resp, "Total Entries: 1"), true)
check("entry names the peer",  has(pr_resp, "Peer Repeater: Ridge"), true)
check("entry node hint",       has(pr_resp, "Node Hint: "), true)
check("entry hint bytes",      has(pr_resp, "AA:BB:CC"), true)
check("entry node name",       has(pr_resp, "Node Name: Ridge"), true)
-- RSSI is unsigned negative dBm and SNR is quarter-decibel steps, so 0x5F
-- and 0x08 read as -95 dBm and 2 dB.
check("entry RSSI",            has(pr_resp, "RSSI: -95 dBm"), true)
check("entry SNR",             has(pr_resp, "SNR: 2.00 dB"), true)
check("entry last heard",      has(pr_resp, "Last Heard (min): 5"), true)
check("entry region code reads as its airport code",
      has(pr_resp, "Supported Flood Regions: SJC"), true)
check("response info line",
      pr_resp.info, " MAC Command: Peer Repeaters Resp (nonce 0xBEEF, 1 of 1 entries)")
check("a clean response has no violations", #pr_resp.violations, 0)

-- Two entries, the first terminated and the last not, and a peer known only
-- from a route: a two-byte hint, signal, and nothing else.
local pr_pages = dissect_payload(
  "02 0B 13AABBCC 1102 FF 021122 2264F8 FF 03DDEEFF 3105")
check("both entries are walked",
      has(pr_pages, "Peer Repeater"), true)
check("the observation-only entry names a repeater hint",
      has(pr_pages, "repeater hint"), true)
check("its signal is still reported", has(pr_pages, "RSSI: -100 dBm"), true)
check("a negative SNR reads as one",  has(pr_pages, "SNR: -2.00 dB"), true)
check("the unterminated final entry is still counted",
      pr_pages.info:find("2 of 2 entries", 1, true) ~= nil, true)
check("a cursored response says more follow",
      pr_pages.info:find("more follow", 1, true) ~= nil, true)
check("a nonceless response says nothing about a nonce",
      pr_pages.info:find("nonce", 1, true), nil)

-- Both commands are addressed to one node, so neither may be flooded.
local pr_bcast = dissect_payload("02 0A 02BEEF", 0)
check("a broadcast Peer Repeaters Request is flagged", #pr_bcast.violations, 1)
check("the rule names the command",
      pr_bcast.violations[1] and
        pr_bcast.violations[1]:find("Peer Repeaters Req", 1, true) ~= nil,
      true)

-- A hint the spec does not allow: a receiver has to make sense of the rest
-- of the entry anyway.
local pr_badhint = dissect_payload("02 0B 2101 FF 0555667788 99 15526964 6765")
check("an out-of-range hint length is flagged",
      pr_badhint.violations[1] and
        pr_badhint.violations[1]:find("must be 2 or 3 bytes", 1, true) ~= nil,
      true)

-- Field widths the spec fixes: Total is one byte, last heard one or two,
-- RSSI/SNR exactly two. Off-size values are flagged, not rendered.
local pr_fat_total = dissect_payload("02 0B 220100")
check("an oversize total is flagged",
      pr_fat_total.violations[1] and
        pr_fat_total.violations[1]:find("total must be 1 byte", 1, true) ~= nil,
      true)
check("an oversize total is not rendered",
      has(pr_fat_total, "Total Entries"), false)

local pr_fat_heard = dissect_payload("02 0B FF 03AABBCC 33010203")
check("an oversize last heard is flagged",
      pr_fat_heard.violations[1] and
        pr_fat_heard.violations[1]:find("must be 1 or 2 bytes", 1, true) ~= nil,
      true)
check("an oversize last heard is not rendered",
      has(pr_fat_heard, "Last Heard"), false)

local pr_thin_signal = dissect_payload("02 0B FF 03AABBCC 215F")
check("a one-byte RSSI/SNR is flagged",
      pr_thin_signal.violations[1] and
        pr_thin_signal.violations[1]:find("must be 2 bytes", 1, true) ~= nil,
      true)

-- ─────────────────────────────────────────────────────────────────────────────
-- Verify Frame / Frame Verified (docs/protocol-legacy/src/mac-commands.md)
--
-- Both carry a 4-byte nonce. A Verify Frame names the frame it asks about in
-- the header's Ack MIC option; a Frame Verified asks to be acknowledged.
-- ─────────────────────────────────────────────────────────────────────────────
section("Verify Frame")

local vf = dissect_payload("02 0C 0A0B0C0D", 2, "11223344")
check("verify frame names the command", has(vf, "Command: Verify Frame (12)"), true)
check("verify frame nonce", has(vf, "Nonce: 0A0B0C0D"), true)
check("verify frame info line carries the nonce",
      vf.info, " MAC Command: Verify Frame (nonce 0x0A0B0C0D)")
check("a verify frame with an Ack MIC is not flagged", #vf.violations, 0)

local vf_bare = dissect_payload("02 0C 0A0B0C0D", 2)
check("a verify frame without an Ack MIC is flagged",
      vf_bare.violations[1] and
        vf_bare.violations[1]:find("Ack MIC option", 1, true) ~= nil,
      true)

local vf_short = dissect_payload("02 0C 0A0B", 2, "11223344")
check("a short verify nonce is flagged",
      vf_short.violations[1] and
        vf_short.violations[1]:find("4-byte nonce", 1, true) ~= nil,
      true)

local fv = dissect_payload("02 0D 0A0B0C0D", 3)
check("frame verified names the command", has(fv, "Command: Frame Verified (13)"), true)
check("frame verified info line carries the nonce",
      fv.info, " MAC Command: Frame Verified (nonce 0x0A0B0C0D)")
check("an ack-requested frame verified is not flagged", #fv.violations, 0)

local fv_unacked = dissect_payload("02 0D 0A0B0C0D", 2)
check("a frame verified that asks for no ack is flagged",
      fv_unacked.violations[1] and
        fv_unacked.violations[1]:find("must request an acknowledgment", 1, true) ~= nil,
      true)

local vf_multicast = dissect_payload("02 0C 0A0B0C0D", 4, "11223344")
check("a multicast verify frame is flagged", #vf_multicast.violations > 0, true)

-- ─────────────────────────────────────────────────────────────────────────────
-- Route Report Request / Route Report (UEP-0016, Route Reports)
--
-- A Request has no fields. A Report carries the destination's reception of
-- the reported copy as hop-record signal bytes, that copy's FHOPS byte, a
-- FLAGS byte (H: the copy carried FHOPS; A: it is the accepted copy; P: some
-- echoed options were left out), and the copy's dynamic options under their
-- Packet Options numbers. A report carrying an Ack MIC option is solicited
-- and stands in for a MAC ack; one without is unsolicited.
--
-- The vectors are UEP-0016 Appendix A's, over its R1–R3 path.
-- ─────────────────────────────────────────────────────────────────────────────
section("Route Reports")
do  -- its own scope: the main chunk is near Lua's 200-local limit

  local rrq = dissect_payload("02 0E", 3)
  check("request names the command", has(rrq, "Command: Route Report Req (14)"), true)
  check("request info line", rrq.info, " MAC Command: Route Report Req")
  check("an ack-requested request is not flagged", #rrq.violations, 0)

  local rrq_unic = dissect_payload("02 0E", 2)
  check("a request without an ack request is not flagged", #rrq_unic.violations, 0)

  local rrq_filler = dissect_payload("02 0E 000000", 3)
  check("request filler is shown", has(rrq_filler, "Filler: 000000"), true)
  check("request filler is counted on the info line",
        rrq_filler.info, " MAC Command: Route Report Req (3 filler bytes)")
  check("request filler is not flagged", #rrq_filler.violations, 0)

  check("a multicast request is flagged", #dissect_payload("02 0E", 4).violations, 1)
  check("a broadcast report is flagged",
        #dissect_payload("02 0F 4B 28 00 02", 0).violations, 1)

  -- The accepted copy: B heard R3 at -97 dBm / 6.25 dB, FHOPS 0 remaining of
  -- 3, H and A set, echoing a complete trace and a region code.
  local ACCEPTED = "02 0F 61 19 03 03 7C F8 0C 65 EF 20 12 00 00 C0 50 5A 1E 42 78 53"
  local rr = dissect_payload(ACCEPTED, 2, "11223344")
  check("report names the command", has(rr, "Command: Route Report (15)"), true)
  check("report RSSI", has(rr, "RSSI: -97 dBm"), true)
  check("report SNR",  has(rr, "SNR: 6.25 dB"), true)
  check("report copy FHOPS", has(rr, "Copy FHOPS: 3 of 3"), true)
  check("report flags", has(rr, "Flags: 0x03 (H, A)"), true)
  check("report echo size", has(rr, "Echoed Options (16 bytes, 2 options)"), true)
  check("echoed trace, most recent first", has(rr, "Trace: "), true)
  check("echoed trace counts its repeaters", has(rr, "(3 repeaters)"), true)
  check("R2→R3 signal",
        has(rr, "Repeater 1: " .. base58.repeater_hint_full(from_hex("F80C"))
                .. ", heard -101 dBm, -4.25 dB SNR"), true)
  check("R1→R2 is unmeasured",
        has(rr, "Repeater 2: " .. base58.repeater_hint_full(from_hex("2012"))
                .. ", hop not measured"), true)
  check("A→R1 signal",
        has(rr, "Repeater 3: " .. base58.repeater_hint_full(from_hex("C050"))
                .. ", heard -90 dBm, 7.50 dB SNR"), true)
  check("echoed region", has(rr, "Region: SJC"), true)
  check("report info line",
        rr.info, " MAC Command: Route Report (solicited, accepted copy, -97 dBm, 6.25 dB SNR)")
  check("a clean solicited report has no violations", #rr.violations, 0)
  check("a solicited report without an ack request draws no note",
        has(rr, "EXPERT:"), false)

  -- The same report with a hints-only echo, as Fitting the Frame shortens it.
  local rr_hints = dissect_payload("02 0F 61 19 03 03 77 FE F8 0C 20 12 C0 50 42 78 53",
                                   2, "11223344")
  check("hints-only echo", has(rr_hints, "Trace (hints only): "), true)
  check("hints-only echo keeps its repeaters", has(rr_hints, "(3 repeaters)"), true)
  check("hints-only echo shows no signal", has(rr_hints, "heard"), false)
  check("hints-only echo is clean", #rr_hints.violations, 0)

  -- Heard directly: no FHOPS, nothing to echo.
  local rr_direct = dissect_payload("02 0F 4B 28 00 02", 2, "11223344")
  check("direct RSSI", has(rr_direct, "RSSI: -75 dBm"), true)
  check("direct SNR",  has(rr_direct, "SNR: 10.00 dB"), true)
  check("direct copy had no FHOPS", has(rr_direct, "Copy FHOPS: none (0x00)"), true)
  check("direct flags", has(rr_direct, "Flags: 0x02 (A)"), true)
  check("direct report has no echo", has(rr_direct, "Echoed Options"), false)
  check("direct info line",
        rr_direct.info, " MAC Command: Route Report (solicited, accepted copy, -75 dBm, 10.00 dB SNR)")
  check("direct report is clean", #rr_direct.violations, 0)

  -- A duplicate that arrived on the second Route Retry.
  local rr_dup = dissect_payload(
    "02 0F 61 19 03 01 61 02 1C F8 0C 65 EF 20 12 00 00 C0 50 5A 1E 42 78 53",
    2, "11223344")
  check("duplicate flags", has(rr_dup, "Flags: 0x01 (H)"), true)
  check("echoed route retry count", has(rr_dup, "Route Retry: count 2"), true)
  check("duplicate echo size", has(rr_dup, "(18 bytes, 3 options)"), true)
  check("duplicate info line names the attempt",
        rr_dup.info, " MAC Command: Route Report (solicited, duplicate, -97 dBm, 6.25 dB SNR, retry 2)")
  check("duplicate report is clean", #rr_dup.violations, 0)

  local rr_retry7 = dissect_payload("02 0F 4B 28 00 00 61 07", 2)
  check("an echoed retry above 3 reads as 3",
        has(rr_retry7, "Route Retry: count 3 (value 0x07 read as 3)"), true)

  -- Unsolicited: no Ack MIC option. It names no packet and may ask for an ack.
  local rr_unsol = dissect_payload("02 0F 4B 28 00 00", 3)
  check("unsolicited info line",
        rr_unsol.info, " MAC Command: Route Report (unsolicited, duplicate, -75 dBm, 10.00 dB SNR)")
  check("an ack-requested unsolicited report is clean", #rr_unsol.violations, 0)
  check("an ack-requested unsolicited report draws no note", has(rr_unsol, "EXPERT:"), false)

  -- A solicited report SHOULD NOT request an acknowledgment: a note, not a
  -- violation.
  for _, pkt in ipairs({3, 7}) do
    local acked = dissect_payload("02 0F 4B 28 00 02", pkt, "11223344")
    check("an ack-requested solicited report draws a note (type " .. pkt .. ")",
          has(acked, "EXPERT: A solicited Route Report should not request an acknowledgment"),
          true)
    check("an ack-requested solicited report is not a violation (type " .. pkt .. ")",
          #acked.violations, 0)
  end

  -- A hop that was not measured.
  local rr_p2p = dissect_payload("02 0F 00 00 00 02", 2, "11223344")
  check("unmeasured signal",
        has(rr_p2p, "Signal: not measured (shared medium or point-to-point link)"), true)
  check("unmeasured signal shows no RSSI", has(rr_p2p, "RSSI:"), false)
  check("unmeasured signal on the info line",
        rr_p2p.info:find("hop not measured", 1, true) ~= nil, true)

  -- Echoed options left out to fit.
  local rr_partial = dissect_payload("02 0F 61 19 03 07 77 FE F8 0C 20 12 C0 50", 2, "11223344")
  check("partial flags", has(rr_partial, "Flags: 0x07 (H, A, P)"), true)
  check("partial echo on the info line",
        rr_partial.info:find("partial echo", 1, true) ~= nil, true)

  -- Repeats keep their order under delta 0, and a dynamic option the
  -- dissector does not know is echoed like any other.
  local rr_repeat = dissect_payload("02 0F 4B 28 00 02 B2 7853 02 8638 32 0102", 2, "11223344")
  check("first Region option", has(rr_repeat, "Region: SJC"), true)
  check("repeated Region option", has(rr_repeat, "Region: US"), true)
  check("unknown dynamic option", has(rr_repeat, "Option 14 (2 bytes)"), true)
  check("repeats and unknown dynamic options are clean", #rr_repeat.violations, 0)

  -- An echoed Region option shows its list or its intent.
  local rr_list = dissect_payload("02 0F 4B 28 00 02 B4 7853 8638", 2, "11223344")
  check("an echoed region list", has(rr_list, "Region: SJC, US"), true)
  local rr_intent = dissect_payload("02 0F 4B 28 00 02 B1 01", 2, "11223344")
  check("an echoed intent", has(rr_intent, "Region: intent 0x01 (unconfined)"), true)

  -- Only dynamic options are echoed.
  local rr_static = dissect_payload("02 0F 4B 28 00 02 84 AABBCCDD", 2, "11223344")
  check("an echoed Ack MIC is flagged",
        rr_static.violations[1] and
          rr_static.violations[1]:find("echoes Ack MIC, which is not a dynamic option", 1, true) ~= nil,
        true)
  local rr_static_unk = dissect_payload("02 0F 4B 28 00 02 C0", 2, "11223344")
  check("an echoed unknown static option is flagged by number",
        rr_static_unk.violations[1] and
          rr_static_unk.violations[1]:find("echoes option 12", 1, true) ~= nil,
        true)

  -- Malformed reports. A receiver ignores their fields; the frame is a
  -- sender's error.
  local rr_short = dissect_payload("02 0F 4B 28", 2, "11223344")
  check("a short report is flagged",
        rr_short.violations[1] and
          rr_short.violations[1]:find("4 bytes), got 2 bytes", 1, true) ~= nil,
        true)
  check("a short report still says it is solicited",
        rr_short.info, " MAC Command: Route Report (solicited)")

  local rr_h_clear = dissect_payload("02 0F 4B 28 21 02", 2, "11223344")
  check("FHOPS without H is flagged",
        rr_h_clear.violations[1] and
          rr_h_clear.violations[1]:find("must be 0x00 when H is clear (is 0x21)", 1, true) ~= nil,
        true)

  local rr_rsvd = dissect_payload("02 0F 4B 28 00 0A", 2, "11223344")
  check("reserved flag bits are flagged",
        rr_rsvd.violations[1] and
          rr_rsvd.violations[1]:find("bits 3–7 are reserved", 1, true) ~= nil,
        true)

  local rr_marker = dissect_payload("02 0F 4B 28 00 02 B2 7853 FF", 2, "11223344")
  check("an end marker in the echo is flagged",
        rr_marker.violations[1] and
          rr_marker.violations[1]:find("must not carry an end marker", 1, true) ~= nil,
        true)
  check("the options before the marker are still shown", has(rr_marker, "Region: SJC"), true)

  local rr_cut = dissect_payload("02 0F 4B 28 00 02 7C F80C", 2, "11223344")
  check("a truncated echo is flagged",
        rr_cut.violations[1] and
          rr_cut.violations[1]:find("echoed options are malformed", 1, true) ~= nil,
        true)
end

-- ─────────────────────────────────────────────────────────────────────────────
-- Signing rules in the app layer (docs/protocol-legacy/src/groups.md,
-- node-identity.md)
--
-- Every multicast carrying text in the emergency group is signed. An
-- advertisement is authenticated by its frame signature, so a hint-only one
-- with an embedded signature is no longer a finding.
-- ─────────────────────────────────────────────────────────────────────────────
section("Signing rules")

local EMERGENCY = {group = {builtin = "emergency"}, mic_verified = true}
local function emergency(signed, pkt_type)
  local extra = {signed = signed}
  for k, v in pairs(EMERGENCY) do extra[k] = v end
  return dissect_payload("03 FF 48656C70", pkt_type or 4, nil, extra)
end
local unsigned_emergency = emergency(false)
check("unsigned emergency chat is flagged", #unsigned_emergency.violations, 1)
check("the flag names the missing signature",
      unsigned_emergency.violations[1] and
        unsigned_emergency.violations[1]:find("without a frame signature (D)", 1, true) ~= nil,
      true)
check("signed emergency chat is not flagged", #emergency(true).violations, 0)
-- Repairs ride group unicast, which authenticates the sender pairwise.
check("unsigned emergency group unicast is not flagged", #emergency(false, 6).violations, 0)

-- Group unicast in the Public group carries only group repair: a
-- resend request (Message Type 2) with the Group Resend flag.
local function on_public(payload_hex, pkt_type)
  return dissect_payload(payload_hex, pkt_type, nil,
                         {group = {builtin = "public"}, mic_verified = true})
end
local function public_group_unicast_flagged(r)
  return r.violations[1] and
    r.violations[1]:find("Public group may carry only", 1, true) ~= nil or false
end
local group_resend = on_public("03 01 02 21 24 60", 6)  -- id 36, group flag
check("a group resend request in the Public group is not flagged", #group_resend.violations, 0)
check("the group resend flag is decoded", has(group_resend, "Group Resend"), true)
check("a group resend request with an ack is not flagged",
      #on_public("03 01 02 21 24 60", 7).violations, 0)
check("a one-to-one resend request in the Public group is flagged",
      public_group_unicast_flagged(on_public("03 01 02 21 24", 6)), true)
check("group unicast chat in the Public group is flagged",
      public_group_unicast_flagged(on_public("03 FF 48656C70", 6)), true)
check("a group unicast MAC command in the Public group is flagged",
      public_group_unicast_flagged(on_public("02 0C 0A0B0C0D", 7)), true)
check("Public group multicast chat is not flagged by the group unicast rule",
      #on_public("03 FF 48656C70", 4).violations, 0)
check("unsigned chat on another group is not flagged",
      #dissect_payload("03 FF 48656C70", 4, nil,
                       {group = {}, mic_verified = true}).violations, 0)
local unsure = dissect_payload("03 FF 48656C70", 4, nil,
                               {group = {builtin = "emergency"}, mic_verified = false})
check("an unverified group carries its caveat",
      unsure.violations[1] and
        unsure.violations[1]:find("group identified by hint only", 1, true) ~= nil,
      true)

-- Role Repeater, no caps, a 64-byte embedded signature, from a hint.
local hint_advert = dissect_payload("01 01 00 FF" .. string.rep("22", 64), 0, nil,
                                    {full_src = false})
check("a hint-only signed advertisement is not flagged", #hint_advert.violations, 0)
check("its embedded signature is still shown", has(hint_advert, "EdDSA Signature"), true)

-- ─────────────────────────────────────────────────────────────────────────────
-- MAC ack verification, end to end through umsh.lua
--
-- Node B's key decrypts Example 4's request, which records V for its ack_mic;
-- each ack below then answers it. 44 5BBB082C is Operator Callsign N0CALL.
-- ─────────────────────────────────────────────────────────────────────────────
section("MAC ack verification")

if not (crypto and crypto.available()) then
  io.write("  SKIP  (luagcrypt not available)\n")
else
  -- What the entry point touches beyond the stubs above: preferences,
  -- dissector tables, and the registration calls made at load.
  frametype = enum_table()
  ProtoField.framenum = field_ctor("framenum")
  Pref = {
    string = function(_, default) return {default = default} end,
    uint   = function(_, default) return {default = default} end,
  }
  DissectorTable = {get = function() return {add = function() end, remove = function() end} end}
  local umsh_proto
  function Proto(abbrev, desc)
    -- Reading a preference yields its value, which starts as the default.
    local prefs = setmetatable({}, {__newindex = function(t, k, pref)
      rawset(t, k, pref.default)
    end})
    umsh_proto = {abbrev = abbrev, name = desc, prefs = prefs,
                  register_heuristic = function() end}
    return umsh_proto
  end
  function TreeItem:set_generated() return self end
  function TreeItem:set_hidden()    return self end

  dofile(_dir .. "../umsh/umsh.lua")
  -- Node B's seed, and Node A by its full key so a hint SRC finds a peer.
  umsh_proto.prefs.privkeys =
    "3132333435363738393A3B3C3D3E3F404142434445464748494A4B4C4D4E4F50:NodeB"
  umsh_proto.prefs.node_names = NODE_A_PUB .. ":NodeA"
  umsh_proto.prefs.group_keys = GROUP_KEY .. ":TestGroup"
  umsh_proto.prefs_changed()
  umsh_proto.init()

  local frame_number = 0
  local function dissect_frame(frame_hex, visited)
    frame_number = frame_number + 1
    tree_log = {}
    local info = {text = ""}
    function info:append(s) self.text = self.text .. s end
    function info:set(s)    self.text = s end
    local cols = setmetatable({}, {
      __index    = {info = info},
      __newindex = function(t, k, v)
        if k == "info" then info:set(v) else rawset(t, k, v) end
      end,
    })
    local pinfo = {number = frame_number, visited = visited or false,
                   abs_ts = frame_number, cols = cols}
    umsh_proto.dissector(ByteArray.new(frame_hex):tvb(), pinfo, record("Frame"))
    return {items = tree_log, info = info.text}
  end

  local EXAMPLE_4 = "DC 6C28FD ED54A59FB1AC3A51239351362941B868E85A60E3D7B2485D828821DC7A69C279"
                 .. " E0 00000001 FF 4CA9EB FEA5FD447A2FE0FFD557B54EE6E89181"
  local request = dissect_frame(EXAMPLE_4)
  check("the request decrypts", has(request, "Decrypted Payload (3 B): 686579"), true)

  local function ack_case(name, frame_hex, verifies, request_frame)
    local ack = dissect_frame(frame_hex)
    request_frame = request_frame or 1
    if verifies then
      check(name .. ": acks the request", ack.info,
            "UMSH UACK (ack for #" .. request_frame .. ")")
      check(name .. ": verified", has(ack, "Keyed ACK Tag Verified: true"), true)
    else
      check(name .. ": correlates only", ack.info,
            "UMSH UACK (correlates with #" .. request_frame .. ", TAG MISMATCH)")
      check(name .. ": not verified", has(ack, "Keyed ACK Tag Verified: false"), true)
    end
    return ack
  end

  ack_case("Example 10, no static option",       "C8 FEA5FD44 16616CD1",             true)
  ack_case("Example 11, operator callsign",      "C8 445BBB082C FEA5FD44 15B256E4", true)
  ack_case("re-ack with flood hops", "C9 21 445BBB082C FEA5FD44 15B256E4",           true)
  local wrong = ack_case("the bare tag beside a callsign",
                         "C8 445BBB082C FEA5FD44 16616CD1", false)
  check("a mismatch shows the tag it expected",
        has(wrong, "Expected ACK Tag: 15B256E4"), true)
  ack_case("tampered callsign", "C8 445BBB082D FEA5FD44 15B256E4", false)
  -- Option 254 is unassigned now: it is an unknown option like any other,
  -- and a dynamic one, so the tag over the bare AAD still verifies.
  local old_marker = ack_case("an ack carrying option 254", "C8 D0F1 FEA5FD44 16616CD1", true)
  check("option 254 is an unknown option", has(old_marker, "Option 254 (0 bytes)"), true)

  -- A group unicast with ack requested (Rust-sealed, FC 13, "Hello") and its
  -- ack: the tag is keyed by the group unicast keys.
  local guar = dissect_frame("F8 B08D E0 0000000D FF 22322B438078 7E945782E6"
                             .. " 09D05525ADD93155D618A79A1EDB09C4")
  local guar_frame = frame_number
  check("the group unicast request decrypts",
        has(guar, "Decrypted Payload (5 B): 48656C6C6F"), true)
  ack_case("ack of a group unicast", "C8 09D05525 26922558", true, guar_frame)
  ack_case("group unicast ack with a wrong tag", "C8 09D05525 26922559", false, guar_frame)

  -- ───────────────────────────────────────────────────────────────────────────
  -- Multicast through the dissector: SRC opens S2 whether or not it is
  -- encrypted, so a cleartext SRC is protected rather than associated.
  -- ───────────────────────────────────────────────────────────────────────────
  section("Multicast verification")

  local MCAST = {
    {"Example 5, encrypted",
     "E0 B08D E0 00000005 FF D44BB60E346DE5F4 F3C48B8F96EAA1EFF61947E849771670"},
    {"Example 6, authenticated",
     "E0 B08D 60 00000003 FF ED54A5 0348656C6C6F 140E9E5253A73FA6583C0C94C15EEA9F"},
    {"authenticated, full SRC and operator callsign",
     "E4 B08D 60 0000000C 445BBB082C FF"
     .. " ED54A59FB1AC3A51239351362941B868E85A60E3D7B2485D828821DC7A69C279"
     .. " 0348656C6C6F 3B8AE10181552D7A11934D0953513121"},
  }
  for _, case in ipairs(MCAST) do
    local r = dissect_frame(case[2])
    check(case[1] .. " verifies", has(r, "EXPERT: MIC verified OK"), true)
  end
  -- The same frame with SRC changed no longer verifies: SRC is covered.
  local forged = dissect_frame(
    "E0 B08D 60 00000003 FF ED54A6 0348656C6C6F 140E9E5253A73FA6583C0C94C15EEA9F")
  check("a forged multicast SRC fails the MIC",
        has(forged, "EXPERT: MIC verification failed"), true)

  -- ───────────────────────────────────────────────────────────────────────────
  -- Group key preferences: channel_keys feeds the same keystore as group_keys.
  -- ───────────────────────────────────────────────────────────────────────────
  section("Group key preferences")

  local function with_group_prefs(group_keys, channel_keys)
    umsh_proto.prefs.group_keys   = group_keys
    umsh_proto.prefs.channel_keys = channel_keys
    umsh_proto.prefs_changed()
    return dissect_frame(MCAST[2][2])
  end

  local only_old = with_group_prefs("", GROUP_KEY .. ":OldPref")
  check("channel_keys alone verifies a multicast",
        has(only_old, "EXPERT: MIC verified OK"), true)
  check("channel_keys alone names the group",
        has(only_old, "Group Name: OldPref"), true)

  local split = with_group_prefs(("A5"):rep(32) .. ":NewPref", GROUP_KEY .. ":OldPref")
  check("channel_keys is read beside group_keys",
        has(split, "Group Name: OldPref"), true)
  local loaded = {}
  for _, group in ipairs(keystore.get_all_groups()) do loaded[group.name] = true end
  check("both preferences load their keys",
        loaded.NewPref and loaded.OldPref, true)

  local twice = with_group_prefs(GROUP_KEY .. ":NewPref", GROUP_KEY .. ":OldPref")
  check("a key in both preferences takes the group_keys label",
        has(twice, "Group Name: NewPref"), true)

  with_group_prefs(GROUP_KEY .. ":TestGroup", "")

  -- ───────────────────────────────────────────────────────────────────────────
  -- Signed frames: test-vectors.md Examples 12 to 14. The signature is shown
  -- and labeled unverified; the MIC, which covers it, is checked.
  -- ───────────────────────────────────────────────────────────────────────────
  section("Signed frames")

  local VERIFIED = "EXPERT: MIC verified OK"
  local SIG_12 = "6460E736CF316BB32F438CA281DE0DE02C3BBEB7A6CB195A5C6055BD46A9F5E7"
              .. "532C96AEF7CCE806C7F4FC462CD9B861CC60D44765F66E4E3A5DDB10913D6D05"
  local EXAMPLE_12 = "E4 B08D 68 0000000C FF"
                  .. " ED54A59FB1AC3A51239351362941B868E85A60E3D7B2485D828821DC7A69C279"
                  .. " 0348656C70 " .. SIG_12 .. " 59967A9D75D9FCDCAA9FAD4C503B2E47"
  local e12 = dissect_frame(EXAMPLE_12)
  check("Example 12: D is shown", has(e12, "Signed (D): 1"), true)
  check("Example 12: no reserved-bit violation", has(e12, "reserved bits"), false)
  check("Example 12: MIC verifies over the signature", has(e12, VERIFIED), true)
  check("Example 12: payload stops before the signature",
        has(e12, "Payload: 0348656C70"), true)
  check("Example 12: signature shown, not verified",
        has(e12, "Signature (not verified): " .. SIG_12), true)
  check("Example 12: the text reaches the app layer without the signature",
        has(e12, "Message Body: Help"), true)
  check("Example 12: info says signed", e12.info:find("(signed)", 1, true) ~= nil, true)

  -- Flip one signature byte: the MIC covers it.
  local tampered = dissect_frame((EXAMPLE_12:gsub(" 6460E7", " 6560E7")))
  check("a changed signature fails the MIC",
        has(tampered, "EXPERT: MIC verification failed"), true)

  local e13 = dissect_frame("E0 B08D E8 0000000D FF"
    .. " 692E617921A20842BF2E1CD86F88A14AE7EF44BCDF1134EC856F930639960C99"
    .. " D670798708EAA80E61BADA28E2B2A85897D59CC28A1233DB1B211853855ECE11"
    .. " 0079F36C991C2410 02BB9A22FEF41A6E919D347241AA42B9")
  check("Example 13: MIC verifies", has(e13, VERIFIED), true)
  check("Example 13: payload decrypts without the signature", has(e13, "Decrypted Payload (5 B): 48656C6C6F"), true)
  check("Example 13: decrypted signature shown, not verified",
        has(e13, "Signature (not verified): "), true)
  check("Example 13: info says signed", e13.info:find("(signed)", 1, true) ~= nil, true)

  local SIG_14 = "0379A8FA3AB86E4F59C76F0EE65C766BD2F103380E62D9AD4EE866E589B356C0"
              .. "54ACF850AFD69ADDB7A38B7C18E877A6AA558468F7012FE091244E6B8952BE0C"
  local SRC_A_FULL = "ED54A59FB1AC3A51239351362941B868E85A60E3D7B2485D828821DC7A69C279"
  local e14 = dissect_frame("C4 " .. SRC_A_FULL .. " 0D37 0000000E " .. SIG_14 .. " FF 4869")
  check("Example 14: option 0 is a frame signature",
        has(e14, "Frame Signature (not verified): counter 14"), true)
  check("Example 14: counter subfield", has(e14, "Frame Counter: 14"), true)
  check("Example 14: signature subfield",
        has(e14, "Signature (not verified): " .. SIG_14), true)
  check("Example 14: payload follows the options", has(e14, "Payload: 4869"), true)
  check("Example 14: info says signed", e14.info:find("(signed)", 1, true) ~= nil, true)
  check("Example 14: no violation", has(e14, "Protocol Violation"), false)

  -- Two Frame Signatures: the broadcast is unsigned, and a sender MUST NOT.
  local OPT0 = "0D37 0000000E " .. SIG_14
  local twice = dissect_frame("C4 " .. SRC_A_FULL .. " " .. OPT0 .. " 0D37 0000000F "
                              .. SIG_14 .. " FF 4869")
  check("two frame signatures: both ignored",
        has(twice, "[ignored: the frame carries 2]"), true)
  check("two frame signatures: unsigned", twice.info:find("signed", 1, true), nil)
  check("two frame signatures: a violation",
        has(twice, "Frame Signature option appears 2 times"), true)

  -- A value of the wrong length is handled as unrecognized.
  local short = dissect_frame("C4 " .. SRC_A_FULL .. " 0D36 0000000E "
                              .. SIG_14:sub(1, 126) .. " FF 4869")
  check("short frame signature: malformed and ignored",
        has(short, "Frame Signature: malformed (67 bytes), ignored"), true)
  check("short frame signature: unsigned", short.info:find("signed", 1, true), nil)

  -- Option 0 is defined for broadcast only. Example 6 with a zero-length
  -- option 0 ahead of its end marker: still a static option, so the MIC is
  -- no longer Example 6's, but the finding does not depend on it.
  local on_mcst = dissect_frame(
    "E0 B08D 60 00000003 00 FF ED54A5 0348656C6C6F 140E9E5253A73FA6583C0C94C15EEA9F")
  check("frame signature on a multicast is a violation",
        has(on_mcst, "Frame Signature option on a packet type that carries SECINFO"), true)

  -- Emergency chat from Node A, "Help", sealed by the dissector's own crypto
  -- under the built-in emergency key: unsigned, then with D set and a
  -- stand-in signature, which the dissector cannot tell from a real one.
  local em_unsigned = dissect_frame("E4 26C7 60 00000001 FF " .. SRC_A_FULL
                                    .. " 03FF48656C70 E66A13C3E6E07518FB1B030C667456F2")
  check("unsigned emergency chat verifies", has(em_unsigned, VERIFIED), true)
  check("unsigned emergency chat is flagged",
        has(em_unsigned, "Chat in the emergency group without a frame signature (D)"), true)
  local em_signed = dissect_frame("E4 26C7 68 00000002 FF " .. SRC_A_FULL .. " 03FF48656C70 "
                                  .. string.rep("22", 64) .. " B56946A829AEB0EAD1B5CE521602B593")
  check("signed emergency chat verifies", has(em_signed, VERIFIED), true)
  check("signed emergency chat is not flagged", has(em_signed, "Protocol Violation"), false)

  -- ───────────────────────────────────────────────────────────────────────────
  -- Options through the dissector
  -- ───────────────────────────────────────────────────────────────────────────
  section("Options through the dissector")

  -- Beacons carry no MIC, so the options walk is all there is to see.
  local function beacon(options_hex)
    return dissect_frame("C0 ED54A5 " .. options_hex)
  end
  local sig = beacon("78 ED545A14 6C2878F4")
  check("trace with signal: path, most recent first",
        has(sig, "Trace: Gy* ← "), true)
  check("trace with signal: two repeaters", has(sig, "(2 repeaters)"), true)
  check("trace with signal: first hop's signal",
        has(sig, "Repeater 1: Gy* (ED:54), heard -90 dBm, 5.00 dB SNR"), true)
  check("trace with signal: negative SNR",
        has(sig, "heard -120 dBm, -3.00 dB SNR"), true)
  local bridged = beacon("74 ED540000")
  check("trace: a zero signal is a bridged hop", has(bridged, ", bridged hop"), true)
  local fe = beacon("75 FEED546C28")
  check("trace FE: hints only", has(fe, "Trace (hints only): "), true)
  check("trace FE: no signal shown", has(fe, "heard"), false)
  local ff = beacon("73 FFED54")
  check("trace FF: shown as truncated",
        has(ff, "Trace (truncated): Gy* (1 most recent repeater)"), true)
  local empty = beacon("70")
  check("trace: empty is a dash", has(empty, "Trace: —"), true)
  local bad = beacon("72 ED54")
  check("trace: length 2 is malformed", has(bad, "Trace: malformed (2 bytes)"), true)
  check("trace: malformed is reported", has(bad, "EXPERT: Malformed Trace value"), true)
  local bad_odd = beacon("73 ED546C")
  check("trace: odd length without a sentinel is malformed",
        has(bad_odd, "Trace: malformed (3 bytes)"), true)

  -- Route Retry carries its count: empty is 1, one byte 2 or 3. A byte
  -- above 3 reads as 3 and anything else as 1, either way flagged.
  check("route retry: empty is count 1", has(beacon("60"), "Route Retry: count 1"), true)
  check("route retry: 02 is count 2", has(beacon("61 02"), "Route Retry: count 2"), true)
  local retry3 = beacon("61 03")
  check("route retry: 03 is count 3", has(retry3, "Route Retry: count 3"), true)
  check("route retry: 03 is not flagged", has(retry3, "EXPERT: Route Retry"), false)
  local retry7 = beacon("61 07")
  check("route retry: 07 reads as 3",
        has(retry7, "Route Retry: count 3 (value 0x07 read as 3)"), true)
  check("route retry: 07 is flagged",
        has(retry7, "EXPERT: Route Retry value must be empty"), true)
  check("route retry: 00 reads as 1",
        has(beacon("61 00"), "Route Retry: count 1 (value 0x00 read as 1)"), true)
  check("route retry: a 2-byte value reads as 1",
        has(beacon("62 0203"), "Route Retry: count 1 (value 0x0203 read as 1)"), true)

  -- Station Callsign at 15 (delta 15 = 13 + extended byte 2), N0CALL.
  local station = beacon("D4 02 5BBB082C")
  check("station callsign is option 15", has(station, "Station Callsign: N0CALL"), true)

  -- Unknown options, labeled with their classes.
  check("option 12 is delivery-critical",
        has(beacon("C0"), "Option 12 (0 bytes) [Delivery-Critical]"), true)
  local both = beacon("D0 00")
  check("option 13 is both",
        has(both, "Option 13 (0 bytes) [Forwarding-Critical, Delivery-Critical]"), true)
  check("option 13 raises both experts",
        has(both, "EXPERT: Unknown forwarding-critical option")
        and has(both, "EXPERT: Unknown delivery-critical option"), true)
  check("option 1 is forwarding-critical",
        has(beacon("10"), "Option 1 (0 bytes) [Forwarding-Critical]"), true)
  local plain16 = beacon("D0 03")
  check("option 16 is non-critical", has(plain16, "Option 16 (0 bytes)"), true)
  check("option 16 raises nothing", has(plain16, "EXPERT: Unknown"), false)

  -- The fence, option 257 (delta 13 + extended byte F4), is known.
  local fence = beacon("D0 F4")
  check("the fence is named", has(fence, "Fence"), true)
  check("the fence raises nothing", has(fence, "EXPERT: Unknown"), false)

  -- An option number past 0xFFFF is malformed, not truncated.
  local over = beacon("E0 FEF2 10")
  check("option number past 0xFFFF is flagged malformed",
        has(over, "EXPERT: Malformed options block: option number 65536 exceeds 0xFFFF"),
        true)
  check("option number past 0xFFFF is not called truncated",
        has(over, "EXPERT: Packet truncated"), false)

  -- ───────────────────────────────────────────────────────────────────────────
  -- Seed-only decryption
  --
  -- With node A's and node B's seeds and no node entries, every pairwise
  -- frame from A to B verifies: the destination hint picks B's seed, and the
  -- peer is the full SRC or, for a hint, A's seed's derived key. The KDF
  -- binds both: the seed's own key and the peer's. Examples 3, 4, 7 and 8
  -- are the spec's; the rest are the same keys and group sealed by the
  -- Rust implementation, "Hello".
  -- ───────────────────────────────────────────────────────────────────────────
  section("Seed-only decryption")

  local SEED_A = "1112131415161718191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F30:SeedA"
  local SEED_B = "3132333435363738393A3B3C3D3E3F404142434445464748494A4B4C4D4E4F50:SeedB"
  local function load_seeds(...)
    umsh_proto.prefs.privkeys     = table.concat({...}, "\n")
    umsh_proto.prefs.node_names   = ""
    umsh_proto.prefs.group_keys   = GROUP_KEY .. ":TestGroup"
    umsh_proto.prefs_changed()
    umsh_proto.init()
  end

  -- The Region option (UEP-0023): a list of region codes, or an intent.
  local list = dissect_frame("C0 ED54A5 B4 7853 5242")
  check("region list: both codes", has(list, "Region: SJC, MFR"), true)
  check("region list: each code", has(list, "Region 2: MFR"), true)
  check("region list: no violation", has(list, "Protocol Violation"), false)
  local named = dissect_frame("C0 ED54A5 B2 C0F9")
  check("region list: a named region's code", has(named, "Region: 0xC0F9"), true)
  local intent = dissect_frame("C0 ED54A5 B1 0A")
  check("region intent: shown unconfined",
        has(intent, "Region: intent 0x0A (unconfined)"), true)
  check("region intent: a sender MUST NOT send one",
        has(intent, "a sender MUST NOT send one"), true)
  local odd = dissect_frame("C0 ED54A5 B3 785352")
  check("region of three bytes: malformed",
        has(odd, "Region: malformed (3 bytes), not forwarded"), true)
  local five = dissect_frame("C0 ED54A5 BA 0640 0680 06C0 0700 0740")
  check("region list of five: a violation",
        has(five, "Region option lists 5 regions"), true)
  local twice = dissect_frame("C0 ED54A5 B2 7853 02 5242")
  check("two region options: the first is read", has(twice, "Region: SJC"), true)
  check("two region options: the second is ignored",
        has(twice, "Region: ignored (not the first)"), true)
  check("two region options: a violation",
        has(twice, "Region option appears 2 times"), true)

  local HELLO = "Decrypted Payload (5 B): 48656C6C6F"
  local MIC_OK = "EXPERT: MIC verified OK"
  local SEED_ONLY = {
    {"unicast, hint SRC (Example 3)",
     "D0 6C28FD ED54A5 E0 0000002A FF 8B6067EB6C F6D239C9051241ED8CA4C2D8891A3458",
     HELLO, true},
    {"unicast, full SRC (Example 4)", EXAMPLE_4,
     "Decrypted Payload (3 B): 686579", false},
    {"unicast with trace, region and flood hops (Example 7)",
     "D1 40 6C28FD ED54A5 E0 0000000A 70 427853 FF B7C459 EC72BDEAE959DB86BAAD149C925FB40B",
     "Decrypted Payload (3 B): 686579", true},
    {"unicast with a static callsign and a trace",
     "D0 6C28FD ED54A5 E0 0000000B 445BBB082C 30 FF 960443C3F6"
     .. " CD9422D4161E2C76BE52D92D9CFE33B5",
     HELLO, true},
    {"group unicast, hint SRC (Example 8)",
     "F0 B08D E0 00000007 FF 1D7D4CCE9C9E B7B1EE014B AF4C3E68BD618247539847CFF90C2870",
     HELLO, true},
    {"group unicast, full SRC",
     "F4 B08D E0 00000009 FF"
     .. " EDF36A6792B11414B64C66D42ED983A7E3C7B274D89BAA76EB5E1A111F87CD2E0BC0FE"
     .. " BC0C17F914 3259E4103D78007323A04B9EE642CDCE",
     HELLO, false},
    {"unencrypted group unicast, hint SRC",
     "F0 B08D 60 00000009 FF 6C28FD ED54A5 48656C6C6F CBD3F2E53FDDB132EE03A1ACE505ABDA",
     MIC_OK, true},
    {"unencrypted group unicast, full SRC",
     "F4 B08D 60 00000009 FF 6C28FD"
     .. " ED54A59FB1AC3A51239351362941B868E85A60E3D7B2485D828821DC7A69C279"
     .. " 48656C6C6F 245E3A3456AA1C6BCD7C34AF158BF558",
     MIC_OK, false},
  }

  for _, order in ipairs({{"A, B", SEED_A, SEED_B}, {"B, A", SEED_B, SEED_A}}) do
    load_seeds(order[2], order[3])
    for _, case in ipairs(SEED_ONLY) do
      local r = dissect_frame(case[2])
      check(case[1] .. " verifies with seeds " .. order[1], has(r, case[3]), true)
      check(case[1] .. " with seeds " .. order[1] .. " reports no failure",
            has(r, "EXPERT: MIC verification failed") or has(r, "EXPERT: Unknown peer key"),
            false)
    end
  end

  -- B's seed alone is the destination, but a hint SRC names a key nothing
  -- holds; a full SRC still verifies. Each frame starts a fresh dissection,
  -- or the full SRCs would teach the key to the hint frames after them.
  load_seeds(SEED_B)
  for _, case in ipairs(SEED_ONLY) do
    umsh_proto.init()
    local r = dissect_frame(case[2])
    if case[4] then
      check(case[1] .. " with one seed reports an unknown peer key",
            has(r, "EXPERT: Unknown peer key"), true)
      check(case[1] .. " with one seed is not a MIC failure",
            has(r, "EXPERT: MIC verification failed"), false)
    else
      check(case[1] .. " with one seed verifies", has(r, case[3]), true)
    end
  end

  -- A's seed is the source of every one of these, and B's key is the peer
  -- it needs: the pairing opens the frame from either end.
  load_seeds(SEED_A)
  for _, case in ipairs(SEED_ONLY) do
    umsh_proto.init()
    check(case[1] .. " from the source's seed needs the destination's key",
          has(dissect_frame(case[2]), "EXPERT: Unknown peer key"), true)
  end
  umsh_proto.prefs.node_names = NODE_B_PUB .. ":NodeB"
  umsh_proto.prefs_changed()
  for _, case in ipairs(SEED_ONLY) do
    check(case[1] .. " verifies from the source's seed", has(dissect_frame(case[2]), case[3]), true)
  end

  -- The destination's key can come from the capture like any other.
  load_seeds(SEED_A)
  dissect_frame("C4 " .. NODE_B_PUB)
  check("a source's seed finds the destination's learned key",
        has(dissect_frame(SEED_ONLY[1][2]), HELLO), true)

  -- A seed that is neither end has nothing to try.
  load_seeds("5152535455565758595A5B5C5D5E5F606162636465666768696A6B6C6D6E6F70:Other")
  check("a seed that is neither end finds no key",
        has(dissect_frame(SEED_ONLY[1][2]), "EXPERT: No key for decryption"), true)

  -- ───────────────────────────────────────────────────────────────────────────
  -- Keys learned from the capture. A's key arrives only as a full SRC, and
  -- B's seed then opens A's hint-only frames.
  -- ───────────────────────────────────────────────────────────────────────────
  section("Learned keys")

  local NODE_A_KEY = from_hex(NODE_A_PUB)
  local NODE_A_HINT = NODE_A_KEY:sub(1, 3)
  local HINT_FRAME = SEED_ONLY[1][2]
  local unknown_peer = "EXPERT: Unknown peer key"

  load_seeds(SEED_B)
  check("a hint frame before the key is seen has no peer",
        has(dissect_frame(HINT_FRAME), unknown_peer), true)
  dissect_frame(EXAMPLE_4)
  check("a hint frame after a full SRC decrypts",
        has(dissect_frame(HINT_FRAME), HELLO), true)

  load_seeds(SEED_B)
  check("a frame before the full SRC starts out undecrypted",
        has(dissect_frame(HINT_FRAME), unknown_peer), true)
  dissect_frame(EXAMPLE_4)
  check("the same frame decrypts when dissected again",
        has(dissect_frame(HINT_FRAME, true), HELLO), true)

  umsh_proto.init()
  check("a restarted dissection forgets learned keys",
        has(dissect_frame(HINT_FRAME), unknown_peer), true)

  dissect_frame(EXAMPLE_4, true)
  check("a re-dissected frame teaches nothing",
        has(dissect_frame(HINT_FRAME), unknown_peer), true)

  -- A claimed key is only a candidate: one sharing the hint costs an attempt
  -- and leaves the real key to be found after it.
  load_seeds(SEED_B)
  keystore.learn_key(NODE_A_HINT .. string.rep("\0", 29))
  dissect_frame(EXAMPLE_4)
  check("a forged key sharing the hint does not hide the real one",
        has(dissect_frame(HINT_FRAME), HELLO), true)
  check("keys sharing a hint are both candidates",
        #keystore.peer_keys(NODE_A_HINT), 2)

  -- y = 1 has no X25519 image, so the conversion divides by zero. A frame
  -- naming it must fail on its MIC, not out of the pairing.
  load_seeds(SEED_B)
  keystore.learn_key("\1" .. string.rep("\0", 31))
  check("a key with no X25519 image fails on the MIC",
        has(dissect_frame(
          "D0 6C28FD 010000 E0 0000002A FF 8B6067EB6C F6D239C9051241ED8CA4C2D8891A3458"),
          "EXPERT: MIC verification failed"), true)

  load_seeds(SEED_B)
  dissect_frame(EXAMPLE_4)
  dissect_frame(EXAMPLE_4)
  check("a key seen twice is learned once", #keystore.peer_keys(NODE_A_HINT), 1)

  load_seeds(SEED_B)
  dissect_frame(HINT_FRAME)
  check("a source hint teaches nothing", #keystore.peer_keys(NODE_A_HINT), 0)

  -- The remaining source forms need no seed to be read.
  local LEARNED_FROM = {
    {"a cleartext multicast SRC", MCAST[3][2]},
    {"an unencrypted group unicast SRC", SEED_ONLY[8][2]},
    {"an encrypted group unicast SRC, by group key alone", SEED_ONLY[6][2]},
  }
  for _, case in ipairs(LEARNED_FROM) do
    load_seeds()
    dissect_frame(case[2])
    check("learned from " .. case[1], keystore.peer_keys(NODE_A_HINT)[1], NODE_A_KEY)
  end

  -- No vector puts a full SRC inside a multicast's ciphertext, so seal one.
  local GROUP = from_hex("B08D")
  local SECINFO = from_hex("E0 00000010")
  local group_keys = crypto.derive_group_keys(from_hex(GROUP_KEY))
  local sealed_body = NODE_A_KEY .. "Hello"
  local sealed_mic = crypto.s2v(group_keys.k_mic,
    {crypto.build_aad(from_hex("E4"), "", {group = GROUP, secinfo = SECINFO})}, sealed_body)
  local sealed = crypto.aes_ctr(group_keys.k_enc,
    crypto.build_ctr_iv(sealed_mic, SECINFO), sealed_body)
  load_seeds()
  local encrypted_mcast = dissect_frame(
    "E4" .. hex(GROUP) .. hex(SECINFO) .. "FF" .. hex(sealed) .. hex(sealed_mic))
  check("an encrypted multicast with a full SRC verifies",
        has(encrypted_mcast, MIC_OK), true)
  check("learned from an encrypted multicast SRC",
        keystore.peer_keys(NODE_A_HINT)[1], NODE_A_KEY)

  -- ───────────────────────────────────────────────────────────────────────────
  -- Transmitted By: what each frame says about who put it on the air.
  -- ───────────────────────────────────────────────────────────────────────────
  section("Transmitted By")

  local b58 = require("base58")
  local SENDER_A = "Transmitted By: " .. b58.node_hint(NODE_A_HINT) .. " (sender)"
  local REPEATER = "Transmitted By: " .. b58.repeater_hint_full(from_hex("AABB")) .. " (repeater)"
  local NOT_SENDER = "Transmitted By: - (not the sender)"
  local EITHER = "Transmitted By: ? (sender or a repeater on its source route)"

  load_seeds(SEED_B)
  local TX_CASES = {
    {"a direct frame",                         "C0 ED54A5",                 SENDER_A},
    {"a flood no one has forwarded",           "C1 30 ED54A5",              SENDER_A},
    {"a flood hop with no trace",              "C1 21 ED54A5",              NOT_SENDER},
    {"an empty trace",                         "C0 ED54A5 70",              SENDER_A},
    {"a lone complete hints-only trace",       "C0 ED54A5 71 FE",           SENDER_A},
    {"a trace record",                         "C0 ED54A5 74 AABB 5A14",    REPEATER},
    {"the newest of two records",              "C0 ED54A5 78 AABB 5A14 CCDD 5A14", REPEATER},
    {"a hints-only trace",                     "C0 ED54A5 73 FE AABB",      REPEATER},
    {"a truncated trace",                      "C0 ED54A5 73 FF AABB",      REPEATER},
    {"a last-resort lone 0xFF",                "C0 ED54A5 71 FF",           NOT_SENDER},
    {"a trace beats the flood count",          "C1 21 ED54A5 74 AABB 5A14", REPEATER},
    {"an empty trace beats a remaining route", "C0 ED54A5 32 AABB 40",      SENDER_A},
    {"an exhausted source route",              "C0 ED54A5 30",              NOT_SENDER},
    {"hints left on a source route",           "C0 ED54A5 32 AABB",         EITHER},
    {"a flood hop beats a remaining route",    "C1 21 ED54A5 32 AABB",      NOT_SENDER},
    {"a malformed trace counts for nothing",   "C0 ED54A5 72 AABB",         SENDER_A},
  }
  for _, case in ipairs(TX_CASES) do
    check(case[1] .. ": " .. case[3], has(dissect_frame(case[2]), case[3]), true)
  end
  check("a frame whose options cannot be read says nothing",
        has(dissect_frame("C0 ED54A5 E0"), "Transmitted By"), false)

  check("a full source key is shown whole",
        has(dissect_frame(EXAMPLE_4), "Transmitted By: " .. b58.key_full(NODE_A_KEY) .. " (sender)"),
        true)
  check("an encrypted multicast shows its decrypted source",
        has(dissect_frame(MCAST[1][2]), SENDER_A), true)
  check("a group unicast shows its decrypted source",
        has(dissect_frame(SEED_ONLY[5][2]), SENDER_A), true)

  -- The ack carries no addresses, so its sender is the request's destination.
  dissect_frame(EXAMPLE_4)
  local SENDER_B = "Transmitted By: " .. b58.node_hint(from_hex("6C28FD")) .. " (sender)"
  check("an ack is transmitted by the request's destination",
        has(dissect_frame("C8 FEA5FD44 16616CD1"), SENDER_B), true)
  umsh_proto.init()
  check("an ack answering nothing has no address to show",
        has(dissect_frame("C8 FEA5FD44 16616CD1"), "Transmitted By: sender"), true)

  umsh_proto.prefs.node_names = NODE_A_PUB .. ":NodeA"
  umsh_proto.prefs_changed()
  check("a named sender shows its name",
        has(dissect_frame("C0 ED54A5"), "Transmitted By: NodeA (sender)"), true)

  umsh_proto.prefs.group_keys = ""
  umsh_proto.prefs_changed()
  check("an unreadable source is still the sender",
        has(dissect_frame(MCAST[1][2]), "Transmitted By: sender"), true)
  check("an unreadable source forwarded is not",
        has(dissect_frame("E1 21 B08D E0 00000005 FF D44BB60E346DE5F4"
                          .. " F3C48B8F96EAA1EFF61947E849771670"), NOT_SENDER), true)
end

-- ─────────────────────────────────────────────────────────────────────────────
-- Results
-- ─────────────────────────────────────────────────────────────────────────────
io.write(string.format(
  "\n─── Results: %d passed, %d failed ───\n", passed, failed))
os.exit(failed > 0 and 1 or 0)
