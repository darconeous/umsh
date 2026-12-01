-- UMSH cryptographic operations
-- Symmetric crypto: layered backend (luagcrypt > Wireshark GcryptCipher + pure-Lua SHA)
-- Curve25519: pure-Lua field arithmetic for Ed25519→X25519 and ECDH

local M = {}

-- ---------------------------------------------------------------------------
-- Byte-string helpers
-- ---------------------------------------------------------------------------

local function xor_bytes(a, b)
  assert(#a == #b, "xor_bytes: lengths differ")
  local out = {}
  for i = 1, #a do
    out[i] = string.char(a:byte(i) ~ b:byte(i))
  end
  return table.concat(out)
end

local function uint16_be(n)
  return string.char((n >> 8) & 0xFF, n & 0xFF)
end

local function uint32_be(n)
  return string.char((n >> 24) & 0xFF, (n >> 16) & 0xFF,
                     (n >>  8) & 0xFF,  n         & 0xFF)
end

-- ---------------------------------------------------------------------------
-- Backend detection—primitives: sha256, sha512, aes_ecb, aes_ctr
-- Priority: luagcrypt > Wireshark GcryptCipher + pure-Lua SHA > nothing
-- ---------------------------------------------------------------------------

-- Pure-Lua SHA-256/SHA-512 (always available, Lua 5.3+)
local sha2 = require("sha2")

-- Low-level primitives (set by backend detection below)
local sha256_fn  = sha2.sha256   -- always available (pure Lua)
local sha512_fn  = sha2.sha512   -- always available (pure Lua)
local aes_ecb_fn = nil            -- set by backend
local aes_ctr_fn = nil            -- set by backend

local gcrypt_ok, gcrypt = pcall(require, "luagcrypt")
local gcrypt_err = nil
if not gcrypt_ok then
  gcrypt_err = tostring(gcrypt)
  gcrypt = nil
end

if gcrypt then
  -- ── Backend A: luagcrypt (full native crypto) ──
  -- Standalone Lua must initialize libgcrypt once; inside Wireshark it is
  -- already initialized and init() throws, so swallow that with pcall.
  pcall(gcrypt.init)
  -- Probe the backend for real before advertising it: a luagcrypt that
  -- loads but cannot open a cipher degrades to "not available" (crypto
  -- checks self-skip) instead of blowing up mid-dissection.
  local probe_ok, probe_err = pcall(function()
    local c = gcrypt.Cipher(gcrypt.CIPHER_AES256, gcrypt.CIPHER_MODE_ECB)
    c:setkey(string.rep("\0", 32))
    c:encrypt(string.rep("\0", 16))
  end)
  if probe_ok then
    aes_ecb_fn = function(key, block)
      local c = gcrypt.Cipher(gcrypt.CIPHER_AES256, gcrypt.CIPHER_MODE_ECB)
      c:setkey(key)
      return c:encrypt(block)
    end
    aes_ctr_fn = function(key, iv, data)
      local c = gcrypt.Cipher(gcrypt.CIPHER_AES256, gcrypt.CIPHER_MODE_CTR)
      c:setkey(key); c:setctr(iv)
      return c:decrypt(data)
    end
  else
    gcrypt_err = "luagcrypt AES probe failed: " .. tostring(probe_err)
  end
end

if not aes_ecb_fn and GcryptCipher then
  -- ── Backend B: Wireshark 4.6+ native GcryptCipher ──
  -- ByteArray conversion helpers
  local function str_to_ba(s)
    local hex = s:gsub(".", function(c) return string.format("%02x", c:byte()) end)
    return ByteArray.new(hex)
  end

  aes_ecb_fn = function(key, block)
    local c = GcryptCipher.open(GCRY_CIPHER_AES256, GCRY_CIPHER_MODE_ECB, 0)
    c:setkey(str_to_ba(key))
    local ba = str_to_ba(block)
    c:encrypt(ba)
    return ba:raw()
  end
  -- GcryptCipher CTR mode has a broken setctr binding in some Wireshark
  -- versions, so implement CTR manually using ECB (which works correctly).
  aes_ctr_fn = function(key, iv, data)
    local counter = {iv:byte(1, 16)}
    local out = {}
    local pos = 1
    while pos <= #data do
      local block = string.char(table.unpack(counter))
      local ks = aes_ecb_fn(key, block)
      local take = math.min(16, #data - pos + 1)
      for i = 1, take do
        out[#out + 1] = string.char(data:byte(pos) ~ ks:byte(i))
        pos = pos + 1
      end
      -- Increment counter (big-endian)
      for j = 16, 1, -1 do
        counter[j] = (counter[j] + 1) & 0xFF
        if counter[j] ~= 0 then break end
      end
    end
    return table.concat(out)
  end
end

local _has_aes = (aes_ecb_fn ~= nil)
function M.available() return _has_aes end
function M.crypto_error()
  if _has_aes then return nil end
  return gcrypt_err or "no AES backend (need luagcrypt or Wireshark 4.6+)"
end

-- ---------------------------------------------------------------------------
-- HMAC-SHA256 (pure Lua, built on sha256_fn)
-- ---------------------------------------------------------------------------

function M.hmac_sha256(key, data)
  local block_size = 64
  if #key > block_size then key = sha256_fn(key) end
  if #key < block_size then key = key .. string.rep("\0", block_size - #key) end
  local ipad, opad = {}, {}
  for i = 1, block_size do
    ipad[i] = string.char(key:byte(i) ~ 0x36)
    opad[i] = string.char(key:byte(i) ~ 0x5c)
  end
  return sha256_fn(table.concat(opad) .. sha256_fn(table.concat(ipad) .. data))
end

-- ---------------------------------------------------------------------------
-- HKDF-SHA256 (RFC 5869)
-- ---------------------------------------------------------------------------

-- Built on HMAC-SHA256 alone, so it works with no AES backend present.
-- Group hints derive through here, and identifying a group by name is
-- worth doing even where nothing can be decrypted.
function M.hkdf(ikm, salt, info, out_len)
  local prk = M.hmac_sha256(salt, ikm)
  local t_prev = ""
  local okm_parts = {}
  local i = 1
  local produced = 0
  while produced < out_len do
    t_prev = M.hmac_sha256(prk, t_prev .. info .. string.char(i))
    okm_parts[#okm_parts + 1] = t_prev
    produced = produced + #t_prev
    i = i + 1
  end
  return table.concat(okm_parts):sub(1, out_len)
end

-- ---------------------------------------------------------------------------
-- AES-CMAC (RFC 4493, built on aes_ecb_fn)
-- ---------------------------------------------------------------------------

-- Double a 16-byte block in GF(2^128) with Rb = 0x87
local function cmac_dbl(block)
  local carry = (block:byte(1) >> 7) & 1
  local r = {}
  for i = 1, 15 do
    r[i] = ((block:byte(i) << 1) | (block:byte(i + 1) >> 7)) & 0xFF
  end
  r[16] = (block:byte(16) << 1) & 0xFF
  if carry == 1 then r[16] = r[16] ~ 0x87 end
  return string.char(table.unpack(r))
end

function M.aes_cmac(key, data_chunks)
  if not _has_aes then return nil, "no crypto" end
  -- Subkey generation
  local L  = aes_ecb_fn(key, string.rep("\0", 16))
  local K1 = cmac_dbl(L)
  local K2 = cmac_dbl(K1)

  local data = table.concat(data_chunks)
  local n = math.ceil(#data / 16)
  if n == 0 then n = 1 end

  local last_complete = (#data > 0) and (#data % 16 == 0)
  local last_block
  if last_complete then
    last_block = xor_bytes(data:sub((n - 1) * 16 + 1, n * 16), K1)
  else
    local partial = data:sub((n - 1) * 16 + 1)
    local padded  = partial .. "\x80" .. string.rep("\0", 16 - #partial - 1)
    last_block = xor_bytes(padded, K2)
  end

  local X = string.rep("\0", 16)
  for i = 1, n - 1 do
    X = aes_ecb_fn(key, xor_bytes(X, data:sub((i - 1) * 16 + 1, i * 16)))
  end
  return aes_ecb_fn(key, xor_bytes(X, last_block))
end

-- ---------------------------------------------------------------------------
-- AES-256-CTR / AES-256-ECB—thin wrappers around backend
-- ---------------------------------------------------------------------------

function M.aes_ctr(key, iv, data)
  if not _has_aes then return nil, "no crypto" end
  return aes_ctr_fn(key, iv, data)
end

function M.aes_ecb(key, block_16)
  if not _has_aes then return nil, "no crypto" end
  return aes_ecb_fn(key, block_16)
end

-- ---------------------------------------------------------------------------
-- S2V (RFC 5297 §2.4, built on aes_cmac + cmac_dbl)
-- ad_components: ordered list of associated-data byte strings (S1..Sn-1)
-- plaintext:     the final vector component Sn
-- ---------------------------------------------------------------------------

function M.s2v(key, ad_components, plaintext)
  if not _has_aes then return nil, "no crypto" end
  local d = M.aes_cmac(key, {string.rep("\0", 16)})
  for _, component in ipairs(ad_components) do
    d = xor_bytes(cmac_dbl(d), M.aes_cmac(key, {component}))
  end
  local t
  if #plaintext >= 16 then
    -- xorend: XOR D into the final 16 bytes of the plaintext
    t = plaintext:sub(1, #plaintext - 16)
        .. xor_bytes(plaintext:sub(#plaintext - 15), d)
  else
    local padded = plaintext .. "\x80" .. string.rep("\0", 16 - #plaintext - 1)
    t = xor_bytes(cmac_dbl(d), padded)
  end
  return M.aes_cmac(key, {t})
end

-- ---------------------------------------------------------------------------
-- CTR IV construction
-- IV = truncate_or_pad_to_16(MIC || SECINFO), then clear the top bit of
-- bytes 9 and 13 (1-indexed) per RFC 5297 §2.6. With a 16-byte MIC the
-- result is exactly the RFC's initial counter Q.
-- ---------------------------------------------------------------------------

function M.build_ctr_iv(mic_bytes, secinfo_bytes)
  local combined = mic_bytes .. secinfo_bytes
  local iv
  if #combined >= 16 then
    iv = combined:sub(1, 16)
  else
    iv = combined .. string.rep("\0", 16 - #combined)
  end
  return iv:sub(1, 8)
      .. string.char(iv:byte(9) & 0x7F)
      .. iv:sub(10, 12)
      .. string.char(iv:byte(13) & 0x7F)
      .. iv:sub(14, 16)
end

-- ---------------------------------------------------------------------------
-- AAD construction (security.md § Associated Data; feed_aad in
-- crates/umsh-core/src/packet.rs)
--
-- The header fields in wire order, without FHOPS and with the FCF's H bit
-- cleared, then each static option as number(2) ‖ length(2) ‖ value, then
-- the terminator FF FF. A group unicast appends its plaintext DST ‖ SRC
-- after the terminator, whether or not the address block is encrypted on
-- the wire:
--
--   Broadcast      FCF ‖ SRC ‖ options ‖ FFFF
--   MAC ack        FCF ‖ options ‖ FFFF
--   Unicast        FCF ‖ DST ‖ SRC ‖ SECINFO ‖ options ‖ FFFF
--   Multicast      FCF ‖ GROUP ‖ SECINFO ‖ options ‖ FFFF
--   Group unicast  FCF ‖ GROUP ‖ SECINFO ‖ options ‖ FFFF ‖ DST ‖ SRC
--
-- A multicast's SRC is never in the AAD: it opens the protected region
-- (S2) whether or not the frame is encrypted.
--
-- fcf_byte:     1-byte string (raw FCF); the packet type comes from it
-- static_opts:  ordered list of {number=N, value=bytes_str}
-- fields:       the header fields the type carries, by name:
--               {dst=3B, src=3B|32B, group=2B, secinfo=5B|7B}
-- ---------------------------------------------------------------------------

M.PKT_BROADCAST = 0
M.PKT_MAC_ACK   = 1
M.PKT_UNICAST   = 2
M.PKT_UNICAST_ACK_REQ = 3
M.PKT_MULTICAST = 4
M.PKT_GROUP_UNICAST = 6
M.PKT_GROUP_UNICAST_ACK_REQ = 7

local AAD_TERMINATOR = "\xFF\xFF"

function M.build_aad(fcf_byte, static_opts, fields)
  fields = fields or {}
  local fcf = fcf_byte:byte(1)
  local pkt_type = (fcf >> 3) & 0x07
  -- The flood-hops-present bit is masked off: FHOPS is a mutable forwarding
  -- budget, and its presence bit travels with it.
  local parts = {string.char(fcf & 0xFE)}
  local function put(field, name)
    if not field then error("build_aad: missing " .. name, 2) end
    parts[#parts + 1] = field
  end

  local group_unicast = pkt_type == M.PKT_GROUP_UNICAST or pkt_type == M.PKT_GROUP_UNICAST_ACK_REQ
  if pkt_type == M.PKT_BROADCAST then
    put(fields.src, "src")
  elseif pkt_type == M.PKT_MAC_ACK then
    -- An ack has no DST, SRC, or SECINFO: options alone follow the FCF.
  elseif pkt_type == M.PKT_UNICAST or pkt_type == M.PKT_UNICAST_ACK_REQ then
    put(fields.dst, "dst")
    put(fields.src, "src")
    put(fields.secinfo, "secinfo")
  elseif pkt_type == M.PKT_MULTICAST or group_unicast then
    put(fields.group, "group")
    put(fields.secinfo, "secinfo")
  else
    error("build_aad: reserved packet type " .. pkt_type, 2)
  end

  for _, opt in ipairs(static_opts or {}) do
    parts[#parts+1] = uint16_be(opt.number)
    parts[#parts+1] = uint16_be(#opt.value)
    parts[#parts+1] = opt.value
  end
  parts[#parts+1] = AAD_TERMINATOR

  if group_unicast then
    put(fields.dst, "dst")
    put(fields.src, "src")
  end
  return table.concat(parts)
end

-- ---------------------------------------------------------------------------
-- Key derivation
-- ---------------------------------------------------------------------------

function M.derive_group_hint(group_key)
  -- group_hint = first 2 bytes of HKDF(ikm=group_key, salt="UMSH-CHAN-ID", info="", L=2)
  local okm, err = M.hkdf(group_key, "UMSH-CHAN-ID", "", 2)
  if not okm then return nil, err end
  return okm
end

-- The 64-byte HKDF output is the RFC 5297 AES-SIV key: the S2V key
-- (k_mic) is the leftmost half, the CTR key (k_enc) the rightmost.

function M.derive_group_keys(group_key)
  local group_hint, err = M.derive_group_hint(group_key)
  if not group_hint then return nil, err end
  local info = "UMSH-MCAST-V2" .. group_hint
  local okm, err2 = M.hkdf(group_key, "UMSH-MCAST-SALT", info, 64)
  if not okm then return nil, err2 end
  return {
    k_mic      = okm:sub(1,  32),
    k_enc      = okm:sub(33, 64),
    group_hint = group_hint,
  }
end

-- The pairwise HKDF info binds both Ed25519 public keys, lower first
-- (byte-wise), so the two ends derive the same keys and a key and its
-- negation, which share an X25519 key, derive different ones:
--   info = "UMSH-UNICAST-V3" ‖ min(PK_a, PK_b) ‖ max(PK_a, PK_b)
--
-- The comparison is byte-wise by hand: Lua's string `<` goes through
-- strcoll, which follows whatever locale the host (Wireshark) set.
local function bytes_less(a, b)
  for i = 1, math.min(#a, #b) do
    local x, y = a:byte(i), b:byte(i)
    if x ~= y then return x < y end
  end
  return #a < #b
end

function M.derive_pairwise_keys(shared_secret, pubkey_a, pubkey_b)
  assert(pubkey_a and #pubkey_a == 32 and pubkey_b and #pubkey_b == 32,
         "derive_pairwise_keys: both 32-byte Ed25519 public keys are required")
  local low, high = pubkey_a, pubkey_b
  if bytes_less(high, low) then low, high = high, low end
  local okm, err = M.hkdf(shared_secret, "UMSH-PAIRWISE-SALT",
                          "UMSH-UNICAST-V3" .. low .. high, 64)
  if not okm then return nil, err end
  return {k_mic = okm:sub(1, 32), k_enc = okm:sub(33, 64)}
end

function M.derive_group_unicast_keys(pairwise_keys, group_keys)
  return {
    k_enc = xor_bytes(pairwise_keys.k_enc, group_keys.k_enc),
    k_mic = xor_bytes(pairwise_keys.k_mic, group_keys.k_mic),
  }
end

-- ---------------------------------------------------------------------------
-- MIC size decode (SCF bits 6-5)
-- ---------------------------------------------------------------------------

local MIC_SIZES = {[0]=4, [1]=8, [2]=12, [3]=16}
function M.mic_size_bytes(scf_mic_code)
  return MIC_SIZES[scf_mic_code] or 16
end

-- ---------------------------------------------------------------------------
-- Packet verify + decrypt (shared core logic)
-- keys:       {k_enc, k_mic}
-- pkt:        {fcf_byte, static_opts, aad_fields, secinfo_raw, body_bytes,
--              mic_bytes, is_encrypted}
--   aad_fields: the header fields build_aad takes ({dst, src, group});
--               SECINFO is taken from secinfo_raw
--   body_bytes: the protected region S2 as it sits on the wire—for a
--               multicast, SRC ‖ PAYLOAD
-- Returns: plaintext, "ok", full_cmac  on success
--          nil, reason               on failure
-- ---------------------------------------------------------------------------

local function packet_aad(pkt)
  local fields = {}
  for k, v in pairs(pkt.aad_fields or {}) do fields[k] = v end
  fields.secinfo = fields.secinfo or pkt.secinfo_raw
  return M.build_aad(pkt.fcf_byte, pkt.static_opts, fields)
end

function M.verify_and_decrypt(keys, pkt)
  local mic_len  = #pkt.mic_bytes
  local aad      = packet_aad(pkt)

  -- AES-SIV: the tag covers the plaintext, not the ciphertext.
  -- When encrypted, decrypt first, then verify MIC on the plaintext.
  local body = pkt.body_bytes
  if pkt.is_encrypted then
    local iv = M.build_ctr_iv(pkt.mic_bytes, pkt.secinfo_raw)
    local plain, e = M.aes_ctr(keys.k_enc, iv, body)
    if not plain then return nil, "ctr failed: " .. (e or "?") end
    body = plain
  end

  local full_tag = M.s2v(keys.k_mic, {aad}, body)
  if not full_tag then return nil, "s2v failed" end

  if full_tag:sub(1, mic_len) ~= pkt.mic_bytes then
    return nil, "mic_mismatch"
  end

  return body, "ok", full_tag
end

-- ---------------------------------------------------------------------------
-- MAC ack tag: the authenticating half of the ack trailer. The other half,
-- ack_mic = first_4(V), is public and needs no key (the caller reads it
-- straight off the wire). V is the acknowledged packet's full S2V output.
--   ack_tag = truncate_4( S2V(k_mic, S1 = ack AAD, S2 = V, S3 = ack_mic) )
-- The ack AAD is the MAC-ack row of build_aad: the FCF with H cleared, the
-- ack's static options, then FF FF. The keys are those that sealed the
-- acknowledged packet: pairwise, or group unicast keys.
-- ---------------------------------------------------------------------------

function M.ack_tag_mic(k_mic, fcf_byte, static_opts, v)
  if not _has_aes then return nil end
  local full = M.s2v(k_mic, {M.build_aad(fcf_byte, static_opts), v}, v:sub(1, 4))
  return full and full:sub(1, 4)
end

-- Whether a received ack's tag verifies against the packet it answers.
-- keys: {k_enc, k_mic} that sealed the acknowledged packet
function M.verify_mac_ack(keys, v, fcf_byte, static_opts, tag)
  if not _has_aes then return nil end
  return M.ack_tag_mic(keys.k_mic, fcf_byte, static_opts, v) == tag
end

-- ---------------------------------------------------------------------------
-- Phase A: Multicast try-decrypt
-- Tries each group in `group_list` whose group_hint matches.
-- Returns payload, src_bytes, group_entry, "ok", or nil + status.
-- The first (3 or 32) bytes of the decrypted body are the source.
-- full_src_flag: true if S flag set (32-byte source), false for 3-byte hint
-- ---------------------------------------------------------------------------

function M.try_decrypt_multicast(pkt_info, group_list, full_src_flag)
  if not _has_aes then return nil, nil, nil, "no crypto" end
  for _, group in ipairs(group_list) do
    if group.group_hint == pkt_info.group_hint and group.derived_keys then
      local dk = group.derived_keys
      local status
      local plain
      plain, status = M.verify_and_decrypt(dk, pkt_info)
      if plain then
        -- Peel off the SRC field from the front of the decrypted body
        local src_len = full_src_flag and 32 or 3
        if #plain < src_len then
          return nil, nil, group, "decrypted too short for src"
        end
        local src_bytes = plain:sub(1, src_len)
        local payload   = plain:sub(src_len + 1)
        return payload, src_bytes, group, "ok"
      end
    end
  end
  return nil, nil, nil, "no matching group key"
end

-- ---------------------------------------------------------------------------
-- Phase A: Group unicast address block decrypt
-- Decrypts ENC_DST_SRC using group k_enc with the masked IV built from
-- the MIC and SECINFO.
-- Returns dst_hint (3 bytes), src (3 or 32 bytes), or nil + status.
-- ---------------------------------------------------------------------------

function M.decrypt_address_block(group_keys, mic_bytes, enc_addr_bytes, full_src_flag, secinfo_bytes)
  if not _has_aes then return nil, nil, "no crypto" end
  -- Per spec: IV = truncate_or_pad_to_16(MIC || SECINFO)
  -- secinfo_bytes is optional; passing "" is equivalent for 16-byte MIC (IV = MIC).
  local iv = M.build_ctr_iv(mic_bytes, secinfo_bytes or "")
  local plain, err = M.aes_ctr(group_keys.k_enc, iv, enc_addr_bytes)
  if not plain then return nil, nil, "ctr failed: " .. (err or "?") end
  local src_len = full_src_flag and 32 or 3
  if #plain < 3 + src_len then
    return nil, nil, "decrypted addr too short"
  end
  local dst_hint = plain:sub(1, 3)
  local src      = plain:sub(4, 3 + src_len)
  return dst_hint, src, "ok"
end

-- ---------------------------------------------------------------------------
-- Phase B: Ed25519 seed → X25519 private scalar
-- h = SHA-512(seed); scalar = h[1..32] with clamping
-- ---------------------------------------------------------------------------

function M.ed25519_seed_to_x25519_scalar(seed_32bytes)
  local digest = sha512_fn(seed_32bytes)   -- 64 bytes
  -- Take first 32 bytes as the scalar
  local b = {digest:byte(1, 32)}
  -- Clamp (little-endian)
  b[1]  = b[1]  & 0xF8
  b[32] = (b[32] & 0x7F) | 0x40
  return string.char(table.unpack(b))
end

-- ---------------------------------------------------------------------------
-- Phase B: Pure-Lua Curve25519 / Ed25519 field arithmetic
--
-- Field: GF(2^255 - 19), 10-limb representation with alternating 26/25-bit
-- limbs (TweetNaCl-style). Limb widths: 26,25,26,25,26,25,26,25,26,25.
-- Multiplication uses Lua floats (53-bit mantissa) for intermediate products
-- to avoid 64-bit integer overflow.
-- ---------------------------------------------------------------------------

local LIMB_BITS = {[0]=26,25,26,25,26,25,26,25,26,25}
local LIMB_MASK = {}
for i = 0, 9 do LIMB_MASK[i] = (1 << LIMB_BITS[i]) - 1 end

-- Load 32-byte little-endian string into 10-limb field element
local function fe_from_bytes(s)
  assert(#s == 32)
  local b = {s:byte(1, 32)}
  local h = {}
  -- Bit cursor
  local bitpos = 0
  for i = 0, 9 do
    local bits = LIMB_BITS[i]
    local v = 0
    for j = 0, bits - 1 do
      local bi = bitpos + j
      local byte_idx = (bi >> 3) + 1
      local bit_idx  = bi & 7
      if ((b[byte_idx] or 0) >> bit_idx & 1) == 1 then
        v = v | (1 << j)
      end
    end
    h[i] = v
    bitpos = bitpos + bits
  end
  return h
end

-- Store 10-limb field element to 32-byte little-endian string
local function fe_to_bytes(h)
  -- Copy and fully reduce
  local q = {}
  for i = 0, 9 do q[i] = h[i] end
  -- Carry chain (3 rounds to ensure full reduction)
  for _ = 1, 3 do
    for i = 0, 8 do
      local c = q[i] >> LIMB_BITS[i]
      q[i+1] = q[i+1] + c
      q[i]   = q[i] & LIMB_MASK[i]
    end
    local c = q[9] >> 25
    q[0] = q[0] + c * 19
    q[9] = q[9] & LIMB_MASK[9]
  end
  -- Final carry
  local c = q[0] >> 26; q[1] = q[1] + c; q[0] = q[0] & LIMB_MASK[0]

  -- Conditional subtract of p
  -- p in 10-limb: {0x3FFFFED,0x1FFFFFF,0x3FFFFFF,0x1FFFFFF,0x3FFFFFF,
  --                0x1FFFFFF,0x3FFFFFF,0x1FFFFFF,0x3FFFFFF,0x1FFFFFF}
  local p = {[0]=0x3FFFFED,0x1FFFFFF,0x3FFFFFF,0x1FFFFFF,0x3FFFFFF,
                  0x1FFFFFF,0x3FFFFFF,0x1FFFFFF,0x3FFFFFF,0x1FFFFFF}
  local t = {}
  for i = 0, 9 do t[i] = q[i] - p[i] end
  for i = 0, 8 do
    if t[i] < 0 then
      t[i+1] = t[i+1] - 1
      t[i] = t[i] + (1 << LIMB_BITS[i])
    end
  end
  if t[9] >= 0 then
    for i = 0, 9 do q[i] = t[i] & LIMB_MASK[i] end
  end

  -- Pack limbs into 256 bits → 32 bytes (little-endian)
  local bits = {}
  local bitpos = 0
  for i = 0, 9 do
    for j = 0, LIMB_BITS[i] - 1 do
      bits[bitpos + j] = (q[i] >> j) & 1
    end
    bitpos = bitpos + LIMB_BITS[i]
  end
  local bytes = {}
  for i = 0, 31 do
    local v = 0
    for j = 0, 7 do
      v = v | ((bits[i*8+j] or 0) << j)
    end
    bytes[i+1] = v
  end
  return string.char(table.unpack(bytes))
end

local function fe_add(a, b)
  local r = {}
  for i = 0, 9 do r[i] = a[i] + b[i] end
  return r
end

local function fe_sub(a, b)
  -- Add 2p to stay positive. 2p limbs:
  -- {0x7FFFFDA,0x3FFFFFE,0x7FFFFFE,0x3FFFFFE,0x7FFFFFE,
  --  0x3FFFFFE,0x7FFFFFE,0x3FFFFFE,0x7FFFFFE,0x3FFFFFE}
  local tp = {[0]=0x7FFFFDA,0x3FFFFFE,0x7FFFFFE,0x3FFFFFE,0x7FFFFFE,
                   0x3FFFFFE,0x7FFFFFE,0x3FFFFFE,0x7FFFFFE,0x3FFFFFE}
  local r = {}
  for i = 0, 9 do r[i] = a[i] - b[i] + tp[i] end
  return r
end

local function fe_carry(h)
  for i = 0, 8 do
    local c = h[i] >> LIMB_BITS[i]
    h[i+1] = h[i+1] + c
    h[i]   = h[i] & LIMB_MASK[i]
  end
  local c = h[9] >> 25
  h[0] = h[0] + c * 19
  h[9] = h[9] & LIMB_MASK[9]
  c = h[0] >> 26
  h[1] = h[1] + c
  h[0] = h[0] & LIMB_MASK[0]
end

local function fe_mul(a, b)
  -- 10x10 schoolbook multiply with reduction mod 2^255-19.
  -- In the alternating 26/25-bit representation, when both i and j are odd,
  -- offset(i)+offset(j) = offset(i+j)+1, so the product needs an extra *2.
  -- For wraparound (i+j >= 10), the base factor is 19 (from 2^255 ≡ 19),
  -- becoming 38 when both indices are odd.
  local c = {}
  for i = 0, 9 do c[i] = 0 end
  for i = 0, 9 do
    local ai = a[i]
    local i_odd = (i & 1) == 1
    for j = 0, 9 do
      local k = i + j
      local both_odd = i_odd and ((j & 1) == 1)
      if k < 10 then
        if both_odd then
          c[k] = c[k] + ai * b[j] * 2
        else
          c[k] = c[k] + ai * b[j]
        end
      else
        if both_odd then
          c[k-10] = c[k-10] + ai * b[j] * 38
        else
          c[k-10] = c[k-10] + ai * b[j] * 19
        end
      end
    end
  end
  fe_carry(c)
  fe_carry(c)
  return c
end

local function fe_sq(a)
  return fe_mul(a, a)
end

-- Compute a^((p-5)/8) = a^(2^252 - 3) for use in square root / inversion
local function fe_pow22523(a)
  local t0, t1, t2

  t0 = fe_sq(a)
  t1 = fe_sq(t0); t1 = fe_sq(t1)
  t1 = fe_mul(a, t1)
  t0 = fe_mul(t0, t1)
  t0 = fe_sq(t0)
  t0 = fe_mul(t1, t0)
  t1 = fe_sq(t0)
  for _ = 1,  4 do t1 = fe_sq(t1) end
  t1 = fe_mul(t0, t1)
  t2 = fe_sq(t1)
  for _ = 1,  9 do t2 = fe_sq(t2) end
  t2 = fe_mul(t1, t2)
  local t3 = fe_sq(t2)
  for _ = 1, 19 do t3 = fe_sq(t3) end
  t2 = fe_mul(t2, t3)
  for _ = 1, 10 do t2 = fe_sq(t2) end
  t1 = fe_mul(t1, t2)
  t2 = fe_sq(t1)
  for _ = 1, 49 do t2 = fe_sq(t2) end
  t2 = fe_mul(t1, t2)
  t3 = fe_sq(t2)
  for _ = 1, 99 do t3 = fe_sq(t3) end
  t2 = fe_mul(t2, t3)
  for _ = 1, 50 do t2 = fe_sq(t2) end
  t1 = fe_mul(t1, t2)
  t1 = fe_sq(t1)
  t1 = fe_sq(t1)
  return fe_mul(a, t1)
end

-- Field inversion: a^(p-2) via Fermat's little theorem
local function fe_invert(a)
  local t0, t1, t2, t3

  t0 = fe_sq(a)
  t1 = fe_sq(t0); t1 = fe_sq(t1)
  t1 = fe_mul(a, t1)
  t0 = fe_mul(t0, t1)
  t2 = fe_sq(t0)
  t1 = fe_mul(t1, t2)
  t2 = fe_sq(t1)
  for _ = 1, 4  do t2 = fe_sq(t2) end
  t1 = fe_mul(t1, t2)

  t2 = fe_sq(t1)
  for _ = 1,  9 do t2 = fe_sq(t2) end
  t2 = fe_mul(t1, t2)
  t3 = fe_sq(t2)
  for _ = 1, 19 do t3 = fe_sq(t3) end
  t2 = fe_mul(t2, t3)
  for _ = 1, 10 do t2 = fe_sq(t2) end
  t1 = fe_mul(t1, t2)

  t2 = fe_sq(t1)
  for _ = 1, 49 do t2 = fe_sq(t2) end
  t2 = fe_mul(t1, t2)
  t3 = fe_sq(t2)
  for _ = 1, 99 do t3 = fe_sq(t3) end
  t2 = fe_mul(t2, t3)
  for _ = 1, 50 do t2 = fe_sq(t2) end
  t1 = fe_mul(t1, t2)
  for _ = 1,  5 do t1 = fe_sq(t1) end
  return fe_mul(t0, t1)
end

local FE_ONE  = fe_from_bytes(string.char(1) .. string.rep("\0", 31))
local FE_ZERO = fe_from_bytes(string.rep("\0", 32))

-- ---------------------------------------------------------------------------
-- Ed25519 compressed public key → X25519 Montgomery u-coordinate
-- Formula: u = (1 + y) / (1 - y) mod p
-- Input: 32-byte LE Ed25519 compressed point (sign bit of x in bit 255)
-- Output: 32-byte LE X25519 u-coordinate
-- ---------------------------------------------------------------------------

function M.ed25519_pub_to_x25519_pub(ed_pub_32bytes)
  if not ed_pub_32bytes or #ed_pub_32bytes ~= 32 then
    return nil, "invalid pubkey length"
  end
  -- Clear the sign bit (bit 255) to extract y
  local b = {ed_pub_32bytes:byte(1, 32)}
  b[32] = b[32] & 0x7F

  local y = fe_from_bytes(string.char(table.unpack(b)))
  local one = FE_ONE

  -- u = (1+y) / (1-y)
  local num   = fe_add(one, y)          -- 1 + y
  local denom = fe_sub(one, y)          -- 1 - y
  local inv   = fe_invert(denom)
  local u     = fe_mul(num, inv)

  fe_carry(u)
  fe_carry(u)
  return fe_to_bytes(u)
end

-- ---------------------------------------------------------------------------
-- X25519 Diffie-Hellman (Montgomery ladder)
-- scalar: 32-byte LE clamped scalar
-- u_in:   32-byte LE u-coordinate of base point
-- Returns 32-byte LE shared secret.
-- ---------------------------------------------------------------------------

function M.x25519(scalar_bytes, u_bytes)
  -- Load and clamp scalar
  local k = {scalar_bytes:byte(1, 32)}
  k[1]  = k[1]  & 0xF8
  k[32] = (k[32] & 0x7F) | 0x40

  -- Load u, clear high bit
  local u_b = {u_bytes:byte(1, 32)}
  u_b[32] = u_b[32] & 0x7F
  local u = fe_from_bytes(string.char(table.unpack(u_b)))

  -- Montgomery ladder
  local function fe_copy(src)
    local d = {}; for i = 0, 9 do d[i] = src[i] end; return d
  end
  local x_1 = fe_copy(u)
  local x_2 = fe_copy(FE_ONE)
  local z_2 = fe_copy(FE_ZERO)
  local x_3 = fe_copy(u)
  local z_3 = fe_copy(FE_ONE)

  -- A24 = 121665
  local A24 = fe_from_bytes(string.char(121665 & 0xFF, (121665 >> 8) & 0xFF,
                            (121665 >> 16) & 0xFF, 0,0,0,0,0,0,0,0,0,0,0,0,0,
                            0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0))

  local swap = 0

  -- Bit 255 is always 0 after clamping; bit 254 is always 1.
  for bit_pos = 254, 0, -1 do
    local byte_idx = bit_pos >> 3   -- 0-indexed
    local bit_idx  = bit_pos & 7
    local k_bit    = (k[byte_idx + 1] >> bit_idx) & 1

    swap = swap ~ k_bit
    -- Conditional swap (branchless in real code; Lua uses branching)
    if swap == 1 then
      x_2, x_3 = x_3, x_2
      z_2, z_3 = z_3, z_2
    end
    swap = k_bit

    -- Montgomery step
    local A  = fe_add(x_2, z_2)
    local AA = fe_sq(A)
    local B  = fe_sub(x_2, z_2)
    local BB = fe_sq(B)
    local E  = fe_sub(AA, BB)
    local C  = fe_add(x_3, z_3)
    local D  = fe_sub(x_3, z_3)
    local DA = fe_mul(D, A)
    local CB = fe_mul(C, B)
    x_3 = fe_sq(fe_add(DA, CB))
    z_3 = fe_mul(x_1, fe_sq(fe_sub(DA, CB)))
    x_2 = fe_mul(AA, BB)
    z_2 = fe_mul(E, fe_add(AA, fe_mul(A24, E)))

    fe_carry(x_2); fe_carry(z_2)
    fe_carry(x_3); fe_carry(z_3)
  end

  -- Final conditional swap
  if swap == 1 then x_2, x_3 = x_3, x_2; z_2, z_3 = z_3, z_2 end

  local result = fe_mul(x_2, fe_invert(z_2))
  fe_carry(result); fe_carry(result)
  return fe_to_bytes(result)
end

-- ---------------------------------------------------------------------------
-- Ed25519 public key from seed: A = a·B, encoded per RFC 8032 §5.1.2
-- The scalar a is the same clamped SHA-512 half that serves as the X25519
-- private scalar. Points are in extended coordinates (X:Y:Z:T), x = X/Z,
-- y = Y/Z, xy = T/Z, and add-2008-hwcd-3, which is complete on this curve,
-- does the doubling too. Not constant-time: it runs once per key the user
-- supplied, when the keystore loads.
-- ---------------------------------------------------------------------------

local function fe_small(n)
  local h = {[0] = n}
  for i = 1, 9 do h[i] = 0 end
  return h
end

local function fe_carried(h) fe_carry(h); return h end

-- d = -121665/121666, and 2d for the addition formula
local ED_D  = fe_mul(fe_sub(FE_ZERO, fe_small(121665)), fe_invert(fe_small(121666)))
local ED_2D = fe_carried(fe_add(ED_D, ED_D))

-- The base point B: y = 4/5, x the even root
local ED_BX = fe_from_bytes(string.char(
  0x1A, 0xD5, 0x25, 0x8F, 0x60, 0x2D, 0x56, 0xC9, 0xB2, 0xA7, 0x25, 0x95,
  0x60, 0xC7, 0x2C, 0x69, 0x5C, 0xDC, 0xD6, 0xFD, 0x31, 0xE2, 0xA4, 0xC0,
  0xFE, 0x53, 0x6E, 0xCD, 0xD3, 0x36, 0x69, 0x21))
local ED_BY = fe_mul(fe_small(4), fe_invert(fe_small(5)))

local function ed_add(p, q)
  local a = fe_mul(fe_sub(p.y, p.x), fe_sub(q.y, q.x))
  local b = fe_mul(fe_add(p.y, p.x), fe_add(q.y, q.x))
  local c = fe_mul(fe_mul(p.t, ED_2D), q.t)
  local d = fe_carried(fe_add(fe_mul(p.z, q.z), fe_mul(p.z, q.z)))
  local e = fe_carried(fe_sub(b, a))
  local f = fe_carried(fe_sub(d, c))
  local g = fe_carried(fe_add(d, c))
  local h = fe_carried(fe_add(b, a))
  return {x = fe_mul(e, f), y = fe_mul(g, h), z = fe_mul(f, g), t = fe_mul(e, h)}
end

function M.ed25519_pubkey_from_seed(seed_32bytes)
  local scalar = M.ed25519_seed_to_x25519_scalar(seed_32bytes)
  local k = {scalar:byte(1, 32)}
  local acc  = {x = FE_ZERO, y = FE_ONE, z = FE_ONE, t = FE_ZERO}
  local base = {x = ED_BX, y = ED_BY, z = FE_ONE, t = fe_mul(ED_BX, ED_BY)}
  -- Bit 255 is clear after clamping.
  for bit_pos = 254, 0, -1 do
    acc = ed_add(acc, acc)
    if (k[(bit_pos >> 3) + 1] >> (bit_pos & 7)) & 1 == 1 then
      acc = ed_add(acc, base)
    end
  end
  local zinv = fe_invert(acc.z)
  local x = fe_to_bytes(fe_mul(acc.x, zinv))
  local y = {fe_to_bytes(fe_mul(acc.y, zinv)):byte(1, 32)}
  y[32] = y[32] | ((x:byte(1) & 1) << 7)
  return string.char(table.unpack(y))
end

-- The X25519 public key for a seed, scalar · u=9.
function M.x25519_pubkey_from_seed(seed_32bytes)
  local scalar, err = M.ed25519_seed_to_x25519_scalar(seed_32bytes)
  if not scalar then return nil, err end
  -- X25519 base point u-coordinate = 9
  local base = string.char(9) .. string.rep("\0", 31)
  return M.x25519(scalar, base)
end

-- ---------------------------------------------------------------------------
-- Phase B: Pairwise key search
-- Both ends of a frame derive the same pairwise keys, so a private-key entry
-- {seed_bytes, ed25519_pubkey, hint3_bytes} opens it from either end. Seeds
-- that are the destination go first, then seeds that are the source; the
-- peer is each Ed25519 key `peer_lookup` offers for the other end, best
-- first. Pairwise keys are cached per pair, so a conversation pays for ECDH
-- once. attempt(pairwise_keys) returns plain, keys, full_cmac on success.
-- src_bytes is a 3-byte hint or a full 32-byte key.
-- Returns plain, "ok", keys, full_cmac, or nil and the reason:
--   "no matching private key"  no seed is either end
--   "unknown peer key"         one is, but no key for the other end is known
--   "mic_mismatch"             every pairing was tried and none verified
-- ---------------------------------------------------------------------------

local pairwise_cache = setmetatable({}, {__mode = "k"})

local function pairwise_for(pk, peer_ed_pubkey)
  local by_peer = pairwise_cache[pk]
  if not by_peer then by_peer = {}; pairwise_cache[pk] = by_peer end
  local keys = by_peer[peer_ed_pubkey]
  if keys == nil then
    local x25519_peer = M.ed25519_pub_to_x25519_pub(peer_ed_pubkey)
    local scalar = M.ed25519_seed_to_x25519_scalar(pk.seed_bytes)
    -- The KDF binds both Ed25519 keys: the local one is the seed's own.
    keys = x25519_peer and pk.ed25519_pubkey
           and M.derive_pairwise_keys(M.x25519(scalar, x25519_peer),
                                      pk.ed25519_pubkey, peer_ed_pubkey)
           or false
    by_peer[peer_ed_pubkey] = keys
  end
  return keys or nil
end

function M.try_pairwise(privkey_list, dst_hint, src_bytes, peer_lookup, attempt)
  if not _has_aes then return nil, "no crypto" end
  local status = "no matching private key"
  for _, ends in ipairs({{dst_hint, src_bytes}, {src_bytes, dst_hint}}) do
    local own, other = ends[1], ends[2]
    for _, pk in ipairs(privkey_list) do
      if own == pk.hint3_bytes or own == pk.ed25519_pubkey then
        if status == "no matching private key" then status = "unknown peer key" end
        for _, peer in ipairs(peer_lookup(other)) do
          if peer ~= pk.ed25519_pubkey then
            local pw = pairwise_for(pk, peer)
            if pw then
              local plain, keys, full_cmac = attempt(pw)
              if plain then return plain, "ok", keys, full_cmac end
              status = "mic_mismatch"
            end
          end
        end
      end
    end
  end
  return nil, status
end

-- ---------------------------------------------------------------------------
-- Phase B: Unicast try-decrypt
-- pkt_info: {fcf_byte, static_opts, dst_hint (3B), src_bytes (3B or 32B),
--            secinfo_raw, is_encrypted, body_bytes, mic_bytes}
-- peer_lookup(addr): the Ed25519 keys an address may hold, best first
-- Returns plaintext, "ok", keys, full_cmac, or nil + status.
-- ---------------------------------------------------------------------------

function M.try_decrypt_unicast(pkt_info, privkey_list, peer_lookup)
  if not _has_aes then return nil, "no crypto" end

  -- Build the verify_and_decrypt packet table once
  local vpkt = {
    fcf_byte         = pkt_info.fcf_byte,
    static_opts      = pkt_info.static_opts,
    aad_fields       = {dst = pkt_info.dst_hint, src = pkt_info.src_bytes},
    secinfo_raw      = pkt_info.secinfo_raw,
    body_bytes       = pkt_info.body_bytes,
    mic_bytes        = pkt_info.mic_bytes,
    is_encrypted     = pkt_info.is_encrypted,
  }

  return M.try_pairwise(privkey_list, pkt_info.dst_hint, pkt_info.src_bytes, peer_lookup,
    function(keys)
      local plain, _, full_cmac = M.verify_and_decrypt(keys, vpkt)
      if plain then return plain, keys, full_cmac end
    end)
end

-- ---------------------------------------------------------------------------
-- Phase B: Group unicast try-decrypt
-- peer_lookup as for try_decrypt_unicast, applied to the decrypted addresses
-- Returns payload_plaintext, dst_hint, src, status, keys, full_cmac; the
-- plaintext is nil on failure, with dst_hint and src when the address block
-- decrypted.
-- ---------------------------------------------------------------------------

function M.try_decrypt_group_unicast(pkt_info, privkey_list, group_list, full_src_flag,
                                     peer_lookup)
  if not _has_aes then return nil, nil, nil, "no crypto" end

  -- First find the group
  local group_entry
  for _, group in ipairs(group_list) do
    if group.group_hint == pkt_info.group_hint then
      group_entry = group; break
    end
  end
  if not group_entry or not group_entry.derived_keys then
    return nil, nil, nil, "no matching group"
  end

  -- Phase 1: decrypt address block using group K_enc
  local dst_hint, src_bytes, addr_err = M.decrypt_address_block(
    group_entry.derived_keys, pkt_info.mic_bytes,
    pkt_info.enc_addr_bytes, full_src_flag, pkt_info.secinfo_raw)
  if not dst_hint then
    return nil, nil, nil, "addr decrypt failed: " .. (addr_err or "?")
  end

  -- Phase 2: the decrypted DST and SRC pick the pairing, and enter the AAD
  -- in plaintext form after its terminator.
  local vpkt = {
    fcf_byte         = pkt_info.fcf_byte,
    static_opts      = pkt_info.static_opts,
    aad_fields       = {group = pkt_info.group_hint, dst = dst_hint, src = src_bytes},
    secinfo_raw      = pkt_info.secinfo_raw,
    body_bytes       = pkt_info.body_bytes,
    mic_bytes        = pkt_info.mic_bytes,
    is_encrypted     = pkt_info.is_encrypted,
  }
  local plain, status, keys, full_cmac = M.try_pairwise(privkey_list, dst_hint, src_bytes,
    peer_lookup, M.group_unicast_attempt(group_entry.derived_keys, vpkt))
  return plain, dst_hint, src_bytes, status, keys, full_cmac
end

-- The try_pairwise attempt for a group unicast: pairwise keys combine with
-- the group's before verifying. Returns the combined keys on success.
function M.group_unicast_attempt(group_keys, vpkt)
  return function(pairwise_keys)
    local group_unicast_keys = M.derive_group_unicast_keys(pairwise_keys, group_keys)
    local plain, _, full_cmac = M.verify_and_decrypt(group_unicast_keys, vpkt)
    if plain then return plain, group_unicast_keys, full_cmac end
  end
end

return M
