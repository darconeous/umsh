-- UMSH key and node-name registry
-- Parses Wireshark preference strings; precomputes group hints when crypto is available.

local M = {}

local base58 = require("base58")

-- Forward reference to crypto module (set after crypto.lua is loaded)
local crypto_ref = nil
function M.set_crypto(c) crypto_ref = c end

-- ---------------------------------------------------------------------------
-- Internal state
-- ---------------------------------------------------------------------------

local nodes    = {}   -- list of {pubkey_hex, pubkey_bytes, hint3_bytes, name}
local privkeys = {}   -- list of {seed_bytes, seed_hex, name, ed25519_pubkey, hint3_bytes}
local groups   = {}   -- list of {raw_key_bytes, name, group_hint, derived_keys}
local learned  = {}   -- 3-byte hint -> list of full keys the capture has shown

-- ---------------------------------------------------------------------------
-- Hex helpers
-- ---------------------------------------------------------------------------

local function hex_to_bytes(hex_str)
  hex_str = hex_str:gsub("%s+", ""):lower()
  if #hex_str % 2 ~= 0 then return nil, "odd hex length" end
  local bytes = {}
  for i = 1, #hex_str, 2 do
    local byte = tonumber(hex_str:sub(i, i+1), 16)
    if not byte then return nil, "invalid hex character at position " .. i end
    bytes[#bytes+1] = string.char(byte)
  end
  return table.concat(bytes)
end

local function bytes_to_hex(bytes_str)
  return (bytes_str:gsub(".", function(c)
    return string.format("%02x", c:byte())
  end))
end

-- ---------------------------------------------------------------------------
-- Group key derivation
-- ---------------------------------------------------------------------------

-- Public Groups: key = HKDF-Extract(salt="UMSH-CHANNEL-V1", ikm=canonical name)
-- This matches the spec formula for Public Groups such as "umsh:gs:public"
local function derive_public_group_key(name)
  if not crypto_ref then return nil end
  -- The name of a umsh:gs: URI is percent-decoded (UEP-0019), then ASCII
  -- letters are folded to lowercase (UEP-0008): Public, PUBLIC, and %50ublic
  -- are one group. Per spec: HMAC-SHA256(key="UMSH-CHANNEL-V1", data=name)
  name = name:gsub("%%(%x%x)", function(hex) return string.char(tonumber(hex, 16)) end)
  name = name:gsub("[A-Z]", string.lower)
  return crypto_ref.hmac_sha256("UMSH-CHANNEL-V1", name)
end

local function compute_group_entry(raw_key_bytes, name, builtin)
  local entry = {
    raw_key_bytes = raw_key_bytes,
    name          = name or "",
    group_hint    = nil,
    derived_keys  = nil,
    -- Set for the well-known groups, whose names carry protocol rules a
    -- 2-byte group hint cannot be trusted to identify on its own.
    builtin       = builtin,
  }
  if crypto_ref then
    local ok, hint = pcall(crypto_ref.derive_group_hint, raw_key_bytes)
    if ok then
      entry.group_hint = hint
      local ok2, dk = pcall(crypto_ref.derive_group_keys, raw_key_bytes)
      if ok2 then entry.derived_keys = dk end
    end
  end
  return entry
end

-- ---------------------------------------------------------------------------
-- Private-key entries
-- The seed's own Ed25519 public key is derived once, here: its hint says
-- which frames the seed can be an end of, and the whole key is the peer when
-- another seed is the other end.
-- ---------------------------------------------------------------------------

local function derive_privkey_pubkey(entry)
  if not crypto_ref then return end
  local ok, pub = pcall(crypto_ref.ed25519_pubkey_from_seed, entry.seed_bytes)
  if ok and pub then
    entry.ed25519_pubkey = pub
    entry.hint3_bytes    = pub:sub(1, 3)
  end
end

local function privkey_entry(seed_bytes, name)
  local entry = {
    seed_bytes = seed_bytes,
    seed_hex   = bytes_to_hex(seed_bytes),
    name       = name,
  }
  derive_privkey_pubkey(entry)
  return entry
end

-- ---------------------------------------------------------------------------
-- Parsing helpers
-- ---------------------------------------------------------------------------

-- A URI without its `?k=v` parameters and `#` fragment, neither of which says
-- anything about a key. They are cut off before any percent-decoding, as in
-- crates/umsh-uri, so an escaped "?" stays part of the text it is in.
local function strip_uri_params(uri)
  return uri:match("^[^?#]*")
end

-- The still percent-encoded name of a umsh:gs: URI, or nil for anything else.
-- An empty name is refused, and so is a third segment: "a:b" must not stand
-- for whichever group "a:b" or "a" would derive.
local function public_uri_name(uri)
  return strip_uri_params(uri):match("^umsh:[gc]s:([^:]+)$")
end

-- Decode a 32-byte key written in any of the forms the rest of the project
-- hands out, so an address copied from umshctl, the phone, or this
-- dissector's own display can be pasted straight in.
--
--   64 hex characters                  the historical form
--   44 base58 characters               what an address looks like everywhere else
--   umsh:n:<44>  / umsh:gk:<44>        node and group-key URIs
--
-- Hex and base58 are told apart by length, the same rule PublicKey::FromStr
-- uses in crates/umsh-core/src/packet.rs. `scheme` names the URI prefix this
-- kind of key accepts, if any; a URI of any other kind is refused rather
-- than quietly read as the wrong sort of key.
local function parse_key_material(str, scheme)
  if not str then return nil end
  str = str:gsub("%s+", "")
  if str == "" then return nil end

  local uri_scheme, body = str:match("^umsh:(%a+):(.+)$")
  if uri_scheme then
    -- `ck` and `cs` are the deprecated spellings of `gk` and `gs`.
    if uri_scheme == "ck" then uri_scheme = "gk" end
    if uri_scheme ~= scheme then return nil end
    str = strip_uri_params(body)
  end

  if #str == 64 and str:match("^[0-9a-fA-F]+$") then
    return hex_to_bytes(str)
  end
  if #str == base58.ENCODED_LEN then
    return base58.decode32(str)
  end
  return nil
end

-- Split a configuration line into its key part and its label.
--
-- The key may itself be a URI containing colons, so the split cannot simply
-- be at the first one.
local function split_key_label(line)
  local uri, label = line:match("^(umsh:%a+:[^:]+):(.*)$")
  if uri then return uri, label end
  if line:match("^umsh:%a+:") then return line, "" end

  local key, lbl = line:match("^([^:]+):(.*)$")
  if key then return key, lbl end
  return line, ""
end

-- Iterate the non-blank, non-comment lines of a preference string, yielding
-- the key text and its label.
local function parse_key_name_lines(pref_str)
  if not pref_str or pref_str == "" then return {} end
  local result = {}
  for line in (pref_str .. "\n"):gmatch("([^\n]*)\n") do
    line = line:match("^%s*(.-)%s*$")  -- trim
    if line ~= "" and line:sub(1,1) ~= "#" then
      local key, name = split_key_label(line)
      result[#result+1] = {key=key, name=(name or ""):match("^%s*(.-)%s*$")}
    end
  end
  return result
end

-- Parse a multi-line group preference string. Lines are either a key in
-- any form parse_key_material accepts, or a group *name* to derive from:
--   <key>:<label>                           raw 32-byte group key
--   umsh:gk:<44-base58>:<label>             group-key URI
--   umsh:gs:<group-name>:<display-name>     Public Group derivation
--   umsh:gs:<group-name>                    Public Group, no display name
-- (`ck` and `cs` are read as `gk` and `gs`.)
local function parse_group_lines(pref_str)
  if not pref_str or pref_str == "" then return {} end
  local result = {}
  for line in (pref_str .. "\n"):gmatch("([^\n]*)\n") do
    line = line:match("^%s*(.-)%s*$")
    if line ~= "" and line:sub(1,1) ~= "#" then
      local key, label = split_key_label(line)
      label = label:match("^%s*(.-)%s*$")
      -- Public Group: umsh:gs:<name> or umsh:gs:<name>:<display>
      local group_name = public_uri_name(key)
      if group_name then
        result[#result+1] = {kind="public", group_name=group_name,
                             name=label ~= "" and label or group_name}
      else
        local bytes = parse_key_material(key, "gk")
        if bytes then
          result[#result+1] = {kind="raw", bytes=bytes, name=label}
        end
      end
    end
  end
  return result
end

-- ---------------------------------------------------------------------------
-- Public: add to, or rebuild, all tables from preference strings
-- ---------------------------------------------------------------------------

-- Append the keys in three preference-format strings to the tables, keeping
-- whatever they already hold. A key listed twice resolves to its first entry.
function M.add(node_pref, privkey_pref, group_pref)
  -- Node name mappings (public key : name)
  for _, item in ipairs(parse_key_name_lines(node_pref or "")) do
    local b = parse_key_material(item.key, "n")
    if b then
      nodes[#nodes+1] = {
        pubkey_hex   = bytes_to_hex(b),
        pubkey_bytes = b,
        hint3_bytes  = b:sub(1, 3),
        name         = item.name,
      }
    end
  end

  -- Private keys (Ed25519 seed : name)
  for _, item in ipairs(parse_key_name_lines(privkey_pref or "")) do
    local b = parse_key_material(item.key)
    if b then privkeys[#privkeys+1] = privkey_entry(b, item.name) end
  end

  -- Group keys
  for _, item in ipairs(parse_group_lines(group_pref or "")) do
    if item.kind == "raw" then
      groups[#groups+1] = compute_group_entry(item.bytes, item.name)
    elseif item.kind == "public" then
      if crypto_ref then
        local key = derive_public_group_key(item.group_name)
        if key then
          groups[#groups+1] = compute_group_entry(key, item.name)
        end
      end
    end
  end
end

-- Replace all tables with the keys in three preference-format strings.
function M.rebuild(node_pref, privkey_pref, group_pref)
  nodes    = {}
  privkeys = {}
  groups   = {}
  M.add(node_pref, privkey_pref, group_pref)
end

-- ---------------------------------------------------------------------------
-- Public: rebuild from UAT table (Pref.uat rows: {type, key, label})
-- Unused while Pref.uat crashes libwireshark on exit (see umsh.lua).
-- ---------------------------------------------------------------------------

function M.rebuild_from_uat(uat_rows)
  nodes    = {}
  privkeys = {}
  groups   = {}

  if not uat_rows then return end
  for _, row in ipairs(uat_rows) do
    local ktype = (row[1] or ""):match("^%s*(.-)%s*$"):lower()
    local key   = (row[2] or ""):match("^%s*(.-)%s*$")
    local label = (row[3] or ""):match("^%s*(.-)%s*$")

    if ktype == "pubkey" or ktype == "node" then
      local b = parse_key_material(key, "n")
      if b then
        nodes[#nodes+1] = {
          pubkey_hex   = bytes_to_hex(b),
          pubkey_bytes = b,
          hint3_bytes  = b:sub(1, 3),
          name         = label,
        }
      end

    elseif ktype == "privkey" then
      local b = parse_key_material(key)
      if b then privkeys[#privkeys+1] = privkey_entry(b, label) end

    -- A `channel` row reads the same as a `group` row.
    elseif ktype == "group" or ktype == "channel" then
      -- Public Group: umsh:gs:<name>
      local group_name = public_uri_name(key)
      if group_name then
        if crypto_ref then
          local gk = derive_public_group_key(group_name)
          if gk then
            groups[#groups+1] = compute_group_entry(gk, label ~= "" and label or group_name)
          end
        end
      else
        local b = parse_key_material(key, "gk")
        if b then
          groups[#groups+1] = compute_group_entry(b, label)
        end
      end
    end
  end
end

-- ---------------------------------------------------------------------------
-- Well-known groups
--
-- `public` and `emergency` are derived from names the spec fixes, so their
-- keys are known to everyone by construction. Adding them unconditionally
-- means emergency traffic verifies and the Public group decrypts with no
-- configuration at all—which is the point of a group whose key is
-- public knowledge.
-- ---------------------------------------------------------------------------

local BUILTIN_GROUPS = {"public", "emergency"}

function M.add_builtin_groups()
  if not crypto_ref then return end
  for _, group_name in ipairs(BUILTIN_GROUPS) do
    local key = derive_public_group_key(group_name)
    if key then
      local existing
      for _, entry in ipairs(groups) do
        if entry.raw_key_bytes == key then existing = entry; break end
      end
      if existing then
        -- Already configured by hand: keep the operator's own label, but
        -- tag it so the rules attached to the name still apply.
        existing.builtin = group_name
      else
        groups[#groups+1] = compute_group_entry(key, group_name, group_name)
      end
    end
  end
end

-- Recompute group hints and keys when crypto becomes available (called after crypto loads)
function M.refresh_group_crypto()
  for i, entry in ipairs(groups) do
    if not entry.group_hint and crypto_ref then
      local ok, hint = pcall(crypto_ref.derive_group_hint, entry.raw_key_bytes)
      if ok then
        entry.group_hint = hint
        local ok2, dk = pcall(crypto_ref.derive_group_keys, entry.raw_key_bytes)
        if ok2 then entry.derived_keys = dk end
      end
    end
  end
  -- Also derive the public keys of privkeys loaded before crypto was set
  for _, pk in ipairs(privkeys) do
    if not pk.ed25519_pubkey then derive_privkey_pubkey(pk) end
  end
end

-- ---------------------------------------------------------------------------
-- Public: lookups
-- ---------------------------------------------------------------------------

-- Find a node by its 3-byte hint prefix.
-- Returns name (string), pubkey_bytes (string or nil), or nil, nil if not found.
function M.lookup_node(hint3_bytes)
  for _, n in ipairs(nodes) do
    if n.hint3_bytes == hint3_bytes then
      return n.name, n.pubkey_bytes
    end
  end
  return nil, nil
end

-- Find a node by its full 32-byte public key.
function M.lookup_node_by_key(pubkey_bytes)
  for _, n in ipairs(nodes) do
    if n.pubkey_bytes == pubkey_bytes then
      return n.name
    end
  end
  return nil
end

-- Remember a full source key seen in the capture, so that the sender's
-- hint-only frames can find it, as any receiver would. Anything else is
-- ignored, which lets a caller pass SRC without checking which form it took.
--
-- Nothing proves a key claimed in a frame, and nothing needs to: a learned
-- key is only ever a candidate for a pairing, and the MIC decides.
function M.learn_key(key)
  if #key ~= 32 then return end
  local hint = key:sub(1, 3)
  local keys = learned[hint]
  if not keys then
    keys = {}
    learned[hint] = keys
  end
  for _, known in ipairs(keys) do
    if known == key then return end
  end
  keys[#keys+1] = key
end

-- Learned keys belong to one capture, so they go whenever dissection restarts.
function M.clear_learned()
  learned = {}
end

-- The Ed25519 keys an address may hold, best first: the key itself when it
-- is a full 32-byte key; for a hint, every node entry, then every private-key
-- entry, then every key learned from the capture whose hint it is.
function M.peer_keys(addr_bytes)
  if #addr_bytes == 32 then return {addr_bytes} end
  local keys, seen = {}, {}
  local function add(key)
    if key and not seen[key] then seen[key] = true; keys[#keys+1] = key end
  end
  for _, n in ipairs(nodes) do
    if n.hint3_bytes == addr_bytes then add(n.pubkey_bytes) end
  end
  for _, pk in ipairs(privkeys) do
    if pk.hint3_bytes == addr_bytes then add(pk.ed25519_pubkey) end
  end
  for _, key in ipairs(learned[addr_bytes] or {}) do add(key) end
  return keys
end

-- Find a group entry by its 2-byte group hint.
function M.get_group_by_hint(hint_bytes)
  for _, entry in ipairs(groups) do
    if entry.group_hint == hint_bytes then
      return entry
    end
  end
  return nil
end

-- Return all private key entries (for trying unicast decryption).
function M.get_all_privkeys()
  return privkeys
end

-- Return all group entries (for trying multicast/group-unicast decryption).
function M.get_all_groups()
  return groups
end

-- ---------------------------------------------------------------------------
-- Key-file loading (optional secondary source, same format as preferences)
-- ---------------------------------------------------------------------------

function M.load_keyfile(path)
  if not path or path == "" then return end
  local f, err = io.open(path, "r")
  if not f then return end  -- Silently ignore missing files

  local node_lines, priv_lines, group_lines = {}, {}, {}
  local section = nil

  for line in f:lines() do
    line = line:match("^%s*(.-)%s*$")
    if line == "" or line:sub(1,1) == "#" then
      -- skip
    elseif line:match("^%[nodes%]") then section = "nodes"
    elseif line:match("^%[privkeys%]") then section = "privkeys"
    elseif line:match("^%[groups%]") then section = "groups"
    -- `[channels]` heads the same section as `[groups]`.
    elseif line:match("^%[channels%]") then section = "groups"
    elseif section == "nodes"    then node_lines[#node_lines+1] = line
    elseif section == "privkeys" then priv_lines[#priv_lines+1] = line
    elseif section == "groups"   then group_lines[#group_lines+1] = line
    else
      -- Flat file without sections: anything that reads as a key is a node.
      local key = split_key_label(line)
      if parse_key_material(key, "n") then
        node_lines[#node_lines+1] = line
      end
    end
  end
  f:close()

  -- Merge into the existing tables, so keys from the preferences survive
  local function join(t) return table.concat(t, "\n") end
  M.add(join(node_lines), join(priv_lines), join(group_lines))
end

-- ---------------------------------------------------------------------------
-- Utility: format a bytes string as colon-separated hex (for display)
-- ---------------------------------------------------------------------------
function M.bytes_to_display_hex(bytes_str)
  local parts = {}
  for i = 1, #bytes_str do
    parts[i] = string.format("%02X", bytes_str:byte(i))
  end
  return table.concat(parts, ":")
end

return M
