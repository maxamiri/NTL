/* NTL protocol core — the v2 binary registry, its version and the signed
 * registry changes (spec 1.0.0, registry.md §4). */

#include "ntl_registry.h"

#include <string.h>

#include "ntl_bytes.h"
#include "ntl_crypto.h"

size_t ntl_registry_entry_len(uint8_t role)
{
	switch (role) {
	case NTL_REGISTRY_ROLE_WIRED:
		return NTL_REGISTRY_ENTRY_WIRED_LEN;
	case NTL_REGISTRY_ROLE_BATTERY:
		return NTL_REGISTRY_ENTRY_BATTERY_LEN;
	default:
		return 0;
	}
}

static bool all_zero(const uint8_t *p, size_t n)
{
	uint8_t acc = 0;

	for (size_t i = 0; i < n; i++) {
		acc |= p[i];
	}
	return acc == 0;
}

/* Read the fields of the entry at `p`; the caller has checked the lengths. */
static void entry_read(const uint8_t *p, uint8_t role, ntl_registry_entry_t *out)
{
	out->device_id = ntl_get_u32be(p);
	out->role = role;
	memcpy(out->public_key, p + 5, NTL_REGISTRY_KEY_LEN);
	memcpy(out->service_uuid, p + 38, NTL_REGISTRY_UUID_LEN);
	memset(out->broadcast_key, 0, sizeof(out->broadcast_key));
	if (role == NTL_REGISTRY_ROLE_WIRED) {
		memcpy(out->broadcast_key, p + 54,
		       NTL_REGISTRY_BROADCAST_KEY_LEN);
	}
}

/* REQ-R-3, REQ-R-4, REQ-R-6 for one entry. `check_key` false leaves out the
 * public key (REQ-R-6), for an entry whose key was checked before. */
static int entry_check(const uint8_t *p, uint8_t role, bool check_key)
{
	uint8_t point[NTL_P256_UNCOMPRESSED_LEN];

	if (ntl_get_u32be(p) == 0) {
		return NTL_ERR_FORMAT; /* REQ-R-3 */
	}
	if (role == NTL_REGISTRY_ROLE_BATTERY &&
	    !all_zero(p + 38, NTL_REGISTRY_UUID_LEN)) {
		return NTL_ERR_FORMAT; /* REQ-R-4 */
	}
	if (check_key && ntl_p256_decompress(p + 5, point) != NTL_OK) {
		return NTL_ERR_FORMAT; /* REQ-R-6 */
	}
	return NTL_OK;
}

static int registry_decode(const uint8_t *buf, size_t len, ntl_registry_t *out,
			   bool check_keys)
{
	uint16_t count;
	uint16_t version;
	uint32_t prev_id = 0;
	size_t off = NTL_REGISTRY_HEADER_LEN;

	if (buf == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	if (len < NTL_REGISTRY_HEADER_LEN) {
		return NTL_ERR_FORMAT;
	}
	if (ntl_get_u32be(buf) != NTL_REGISTRY_MAGIC) {
		return NTL_ERR_FORMAT; /* REQ-R-1 */
	}
	if (buf[4] != NTL_REGISTRY_FORMAT_VERSION || buf[5] != 0x00u) {
		return NTL_ERR_FORMAT; /* REQ-R-1 */
	}
	version = ntl_get_u16be(buf + 6);
	count = ntl_get_u16be(buf + 8);

	for (uint16_t i = 0; i < count; i++) {
		uint8_t role;
		size_t elen;
		uint32_t id;

		if (len - off < 5) {
			return NTL_ERR_FORMAT;
		}
		role = buf[off + 4];
		elen = ntl_registry_entry_len(role);
		if (elen == 0) {
			return NTL_ERR_FORMAT; /* REQ-R-3 */
		}
		if (len - off < elen) {
			return NTL_ERR_FORMAT; /* REQ-R-1: truncated */
		}
		id = ntl_get_u32be(buf + off);
		if (i > 0 && id <= prev_id) {
			return NTL_ERR_FORMAT; /* REQ-R-2 */
		}
		if (entry_check(buf + off, role, check_keys) != NTL_OK) {
			return NTL_ERR_FORMAT;
		}
		prev_id = id;
		off += elen;
	}
	if (off != len) {
		return NTL_ERR_FORMAT; /* REQ-R-1: trailing octets, count mismatch */
	}

	out->file = buf;
	out->len = len;
	out->version = version;
	out->entry_count = count;
	return NTL_OK;
}

int ntl_registry_decode(const uint8_t *buf, size_t len, ntl_registry_t *out)
{
	return registry_decode(buf, len, out, true);
}

int ntl_registry_encode(const ntl_registry_entry_t *entries, uint16_t count,
			uint16_t version, uint8_t *out, size_t out_size)
{
	size_t need = NTL_REGISTRY_HEADER_LEN;
	size_t off;
	uint32_t prev_id = 0;

	if (out == NULL || (count > 0 && entries == NULL)) {
		return NTL_ERR_PARAM;
	}
	for (uint16_t i = 0; i < count; i++) {
		size_t elen = ntl_registry_entry_len(entries[i].role);

		if (elen == 0) {
			return NTL_ERR_FORMAT;
		}
		need += elen;
	}
	if (out_size < need) {
		return NTL_ERR_NO_SPACE;
	}

	ntl_put_u32be(out, NTL_REGISTRY_MAGIC);
	out[4] = NTL_REGISTRY_FORMAT_VERSION;
	out[5] = 0x00u;
	ntl_put_u16be(out + 6, version);
	ntl_put_u16be(out + 8, count);

	off = NTL_REGISTRY_HEADER_LEN;
	for (uint16_t i = 0; i < count; i++) {
		const ntl_registry_entry_t *e = &entries[i];
		size_t elen = ntl_registry_entry_len(e->role);
		uint8_t point[NTL_P256_UNCOMPRESSED_LEN];
		size_t used = 0;

		if (e->device_id == 0) {
			return NTL_ERR_FORMAT; /* REQ-R-3 */
		}
		if (i > 0 && e->device_id <= prev_id) {
			return NTL_ERR_FORMAT; /* REQ-R-2 */
		}
		if (e->role == NTL_REGISTRY_ROLE_BATTERY &&
		    !all_zero(e->service_uuid, NTL_REGISTRY_UUID_LEN)) {
			return NTL_ERR_FORMAT; /* REQ-R-4 */
		}
		if (ntl_p256_decompress(e->public_key, point) != NTL_OK) {
			return NTL_ERR_FORMAT; /* REQ-R-6 */
		}
		if (ntl_registry_entry_encode(e, out + off, out_size - off,
					      &used) != NTL_OK) {
			return NTL_ERR_FORMAT;
		}
		(void)elen;
		prev_id = e->device_id;
		off += used;
	}
	return NTL_OK;
}

int ntl_registry_entry_at(const ntl_registry_t *reg, uint16_t index,
			  ntl_registry_entry_t *out)
{
	size_t off = NTL_REGISTRY_HEADER_LEN;

	if (reg == NULL || out == NULL || reg->file == NULL) {
		return NTL_ERR_PARAM;
	}
	if (index >= reg->entry_count) {
		return NTL_ERR_NOT_FOUND;
	}
	for (uint16_t i = 0; i < index; i++) {
		size_t elen = ntl_registry_entry_len(reg->file[off + 4]);

		if (elen == 0 || off + elen > reg->len) {
			return NTL_ERR_FORMAT;
		}
		off += elen;
	}
	if (off + 5 > reg->len) {
		return NTL_ERR_FORMAT;
	}
	entry_read(reg->file + off, reg->file[off + 4], out);
	return NTL_OK;
}

int ntl_registry_entry_decode(const uint8_t *buf, size_t len, size_t *used,
			      ntl_registry_entry_t *out)
{
	uint8_t role;
	size_t elen;

	if (buf == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	if (len < 5) {
		return NTL_ERR_LENGTH;
	}
	role = buf[4];
	elen = ntl_registry_entry_len(role);
	if (elen == 0) {
		return NTL_ERR_FORMAT; /* REQ-R-3 */
	}
	if (len < elen) {
		return NTL_ERR_LENGTH;
	}
	if (entry_check(buf, role, true) != NTL_OK) {
		return NTL_ERR_FORMAT;
	}
	entry_read(buf, role, out);
	if (used != NULL) {
		*used = elen;
	}
	return NTL_OK;
}

int ntl_registry_entry_encode(const ntl_registry_entry_t *entry, uint8_t *out,
			      size_t out_size, size_t *used)
{
	size_t elen;
	uint8_t point[NTL_P256_UNCOMPRESSED_LEN];

	if (entry == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	elen = ntl_registry_entry_len(entry->role);
	if (elen == 0) {
		return NTL_ERR_FORMAT;
	}
	if (out_size < elen) {
		return NTL_ERR_NO_SPACE;
	}
	if (entry->device_id == 0) {
		return NTL_ERR_FORMAT;
	}
	if (entry->role == NTL_REGISTRY_ROLE_BATTERY &&
	    !all_zero(entry->service_uuid, NTL_REGISTRY_UUID_LEN)) {
		return NTL_ERR_FORMAT;
	}
	if (ntl_p256_decompress(entry->public_key, point) != NTL_OK) {
		return NTL_ERR_FORMAT;
	}
	ntl_put_u32be(out, entry->device_id);
	out[4] = entry->role;
	memcpy(out + 5, entry->public_key, NTL_REGISTRY_KEY_LEN);
	memcpy(out + 38, entry->service_uuid, NTL_REGISTRY_UUID_LEN);
	if (entry->role == NTL_REGISTRY_ROLE_WIRED) {
		memcpy(out + 54, entry->broadcast_key,
		       NTL_REGISTRY_BROADCAST_KEY_LEN);
	}
	if (used != NULL) {
		*used = elen;
	}
	return NTL_OK;
}

int ntl_registry_lookup(const ntl_registry_t *reg, uint32_t device_id,
			uint8_t role, ntl_registry_entry_t *out)
{
	size_t off = NTL_REGISTRY_HEADER_LEN;

	if (reg == NULL || out == NULL || reg->file == NULL) {
		return NTL_ERR_PARAM;
	}
	if (ntl_registry_entry_len(role) == 0) {
		return NTL_ERR_PARAM;
	}
	for (uint16_t i = 0; i < reg->entry_count; i++) {
		size_t elen;
		uint32_t id;

		if (off + 5 > reg->len) {
			return NTL_ERR_NOT_FOUND;
		}
		elen = ntl_registry_entry_len(reg->file[off + 4]);
		if (elen == 0 || off + elen > reg->len) {
			return NTL_ERR_NOT_FOUND;
		}
		id = ntl_get_u32be(reg->file + off);
		if (id > device_id) {
			break;
		}
		if (id == device_id) {
			if (reg->file[off + 4] != role) {
				return NTL_ERR_NOT_FOUND; /* REQ-R-7 */
			}
			entry_read(reg->file + off, role, out);
			return NTL_OK;
		}
		off += elen;
	}
	return NTL_ERR_NOT_FOUND;
}

int ntl_registry_public_key(const ntl_registry_entry_t *entry,
			    uint8_t out[NTL_P256_UNCOMPRESSED_LEN])
{
	if (entry == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	return ntl_p256_decompress(entry->public_key, out);
}

bool ntl_registry_is_newer(uint16_t a, uint16_t b)
{
	uint16_t diff = (uint16_t)(a - b);

	return diff > 0u && diff < 0x8000u;
}

/* ======================================================================== */
/* Signed registry changes                                                   */
/* ======================================================================== */

static const uint8_t SIG_LABEL[] = "NTL-v1 registry"; /* 15 octets, REQ-C-13 */
#define SIG_LABEL_LEN 15u

/* The length of the entry at p with `avail` octets left: 55 (add or replace of
 * a battery device), 71 (add or replace of a wired device) or 5 (remove). 0
 * when the operation octet or the role octet is not one of the three, or when
 * fewer octets are present than the entry needs (*short_read says which). */
static size_t change_entry_len(const uint8_t *p, size_t avail, bool *short_read)
{
	size_t body;

	*short_read = false;
	if (avail < 1u) {
		*short_read = true;
		return 0;
	}
	switch (p[0]) {
	case 0x01u: /* add */
	case 0x02u: /* replace */
		if (avail < 6u) { /* operation, device ID, role octet */
			*short_read = true;
			return 0;
		}
		body = ntl_registry_entry_len(p[5]); /* the role octet */
		if (body == 0) {
			return 0;
		}
		break;
	case 0x03u: /* remove */
		body = 4u;
		break;
	default:
		return 0;
	}
	if (avail < 1u + body) {
		*short_read = true;
		return 0;
	}
	return 1u + body;
}

void ntl_change_iter_init(const ntl_change_t *ch, ntl_change_iter_t *it)
{
	if (ch == NULL || it == NULL) {
		return;
	}
	it->p = ch->entries;
	it->left = ch->entries_len;
	it->index = 0;
}

int ntl_change_iter_next(ntl_change_iter_t *it, uint8_t *operation,
			 const uint8_t **body, size_t *body_len,
			 uint32_t *device_id)
{
	size_t l;
	bool short_read;

	if (it == NULL || it->p == NULL) {
		return NTL_ERR_PARAM;
	}
	if (it->left == 0u) {
		return NTL_ERR_NOT_FOUND; /* after the last entry */
	}
	l = change_entry_len(it->p, it->left, &short_read);
	if (l == 0) {
		return short_read ? NTL_ERR_LENGTH : NTL_ERR_FORMAT;
	}
	if (operation != NULL) {
		*operation = it->p[0];
	}
	if (body != NULL) {
		*body = it->p + 1u;
	}
	if (body_len != NULL) {
		*body_len = l - 1u;
	}
	if (device_id != NULL) {
		*device_id = ntl_get_u32be(it->p + 1u);
	}
	it->p += l;
	it->left -= l;
	it->index++;
	return NTL_OK;
}

int ntl_change_parse(const uint8_t *buf, size_t len, ntl_change_t *out)
{
	size_t off;
	size_t total;
	uint16_t k;
	uint32_t prev_id = 0;

	if (buf == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	if (len < 6u) {
		return NTL_ERR_LENGTH;
	}
	k = ntl_get_u16le(buf + 4);
	if (k == 0u) {
		return NTL_ERR_FORMAT; /* REQ-R-15: the count is at least 1 */
	}
	off = 6u;
	for (uint16_t i = 0; i < k; i++) {
		size_t l;
		uint32_t id;
		bool short_read;

		if (off >= len) {
			return NTL_ERR_LENGTH;
		}
		l = change_entry_len(buf + off, len - off, &short_read);
		if (l == 0) {
			return short_read ? NTL_ERR_LENGTH : NTL_ERR_FORMAT;
		}
		/* REQ-R-15: the entries are in strictly ascending device-ID
		 * order (this rejects a repeated device and an unsorted change
		 * in one rule, as REQ-R-2 for a file). */
		id = ntl_get_u32be(buf + off + 1u);
		if (i > 0 && id <= prev_id) {
			return NTL_ERR_FORMAT;
		}
		prev_id = id;
		off += l;
	}
	if (len - off < NTL_SIG_LEN) {
		return NTL_ERR_LENGTH;
	}
	total = off + NTL_SIG_LEN;
	out->from_version = ntl_get_u16le(buf);
	out->to_version = ntl_get_u16le(buf + 2u);
	out->count = k;
	out->change = buf + 4u;
	out->change_len = total - 4u - NTL_SIG_LEN; /* 2 + S */
	out->entries = buf + 6u;
	out->entries_len = off - 6u; /* S */
	out->signature = buf + off;
	out->raw = buf;
	out->raw_len = total;
	return NTL_OK;
}

int ntl_change_sig_input(const ntl_change_t *ch, uint8_t *out, size_t cap)
{
	size_t need;

	if (ch == NULL || out == NULL || ch->change == NULL) {
		return NTL_ERR_PARAM;
	}
	need = SIG_LABEL_LEN + 2u + 2u + ch->change_len;
	if (cap < need) {
		return NTL_ERR_NO_SPACE;
	}
	memcpy(out, SIG_LABEL, SIG_LABEL_LEN);
	ntl_put_u16le(out + SIG_LABEL_LEN, ch->from_version);
	ntl_put_u16le(out + SIG_LABEL_LEN + 2u, ch->to_version);
	memcpy(out + SIG_LABEL_LEN + 4u, ch->change, ch->change_len);
	return (int)need;
}

int ntl_change_verify(const uint8_t platform_pub33[NTL_REGISTRY_KEY_LEN],
		      const ntl_change_t *ch)
{
	uint8_t versions[4];
	const uint8_t *parts[3];
	size_t lens[3];

	if (platform_pub33 == NULL || ch == NULL) {
		return NTL_ERR_PARAM;
	}
	if ((uint32_t)ch->to_version !=
	    (((uint32_t)ch->from_version + 1u) & 0xFFFFu)) {
		return NTL_OUTCOME_BAD_STATE; /* REQ-R-16: to = from + 1 */
	}
	if (ch->change == NULL || ch->signature == NULL) {
		return NTL_ERR_PARAM;
	}
	/* REQ-C-13, REQ-R-16: sigInput = the label || u16le(from) || u16le(to) ||
	 * the count and the entries. It is hashed in parts and never joined: a
	 * change holds as many entries as fit in a payload. */
	ntl_put_u16le(versions, ch->from_version);
	ntl_put_u16le(versions + 2u, ch->to_version);
	parts[0] = SIG_LABEL;
	lens[0] = SIG_LABEL_LEN;
	parts[1] = versions;
	lens[1] = sizeof(versions);
	parts[2] = ch->change;
	lens[2] = ch->change_len;
	if (ntl_ecdsa_verify_parts(platform_pub33, parts, lens, 3u,
				   ch->signature) != NTL_OK) {
		return NTL_OUTCOME_BAD_TAG;
	}
	return NTL_OK;
}

int ntl_registry_holder_init(ntl_registry_holder_t *h, uint8_t *buf, size_t cap,
			     const uint8_t *file, size_t len)
{
	ntl_registry_t view;
	int rc;

	if (h == NULL || buf == NULL || file == NULL) {
		return NTL_ERR_PARAM;
	}
	if (len > cap) {
		return NTL_ERR_NO_SPACE;
	}
	rc = ntl_registry_decode(file, len, &view);
	if (rc != NTL_OK) {
		return rc;
	}
	memcpy(buf, file, len);
	h->buf = buf;
	h->cap = cap;
	h->len = len;
	/* the copy of the file that was just checked in full */
	rc = registry_decode(h->buf, h->len, &h->view, false);
	return rc;
}

/* The offset and length of the entry of `device_id`, any role; false when the
 * registry holds none. */
static bool find_entry(const ntl_registry_t *reg, uint32_t device_id,
		       size_t *off, size_t *elen)
{
	size_t pos = NTL_REGISTRY_HEADER_LEN;

	for (uint16_t i = 0; i < reg->entry_count; i++) {
		size_t l;

		if (pos + 5 > reg->len) {
			return false;
		}
		l = ntl_registry_entry_len(reg->file[pos + 4]);
		if (l == 0 || pos + l > reg->len) {
			return false;
		}
		if (ntl_get_u32be(reg->file + pos) == device_id) {
			*off = pos;
			*elen = l;
			return true;
		}
		if (ntl_get_u32be(reg->file + pos) > device_id) {
			break;
		}
		pos += l;
	}
	return false;
}

int ntl_registry_check_change(const ntl_registry_holder_t *h,
			      const uint8_t platform_pub33[NTL_REGISTRY_KEY_LEN],
			      const ntl_change_t *ch)
{
	ntl_change_iter_t it;
	uint8_t op;
	const uint8_t *body;
	size_t body_len;
	uint32_t id;
	size_t off;
	size_t elen;
	int rc;

	if (h == NULL || platform_pub33 == NULL || ch == NULL) {
		return NTL_ERR_PARAM;
	}
	if (ch->from_version != h->view.version) {
		return NTL_OUTCOME_BAD_STATE; /* REQ-R-17 step 1 */
	}
	rc = ntl_change_verify(platform_pub33, ch);
	if (rc != NTL_OK) {
		return rc;
	}
	/* REQ-R-17 step 3, for every entry of the change and before anything is
	 * changed (all or nothing, REQ-R-17). The entries are in strictly
	 * ascending device-ID order and each device ID appears once (REQ-R-15,
	 * checked by ntl_change_parse), so the entries do not depend on one
	 * another: each one is checked against the registry of version n. */
	ntl_change_iter_init(ch, &it);
	while (ntl_change_iter_next(&it, &op, &body, &body_len, &id) ==
	       NTL_OK) {
		if (op == 0x03u) { /* remove: u32be(device ID) */
			if (body_len != 4u || id == 0u) {
				return NTL_ERR_FORMAT; /* REQ-R-3, REQ-R-15 */
			}
		} else { /* add, replace: one registry entry */
			ntl_registry_entry_t e;
			size_t used = 0;

			/* REQ-R-15: the entry passes REQ-R-3, REQ-R-4 and
			 * REQ-R-6 as a file's entry does — the key of a new
			 * entry is decompressed here, the keys already held are
			 * not checked again (ntl_registry_holder_apply). */
			if (ntl_registry_entry_decode(body, body_len, &used,
						      &e) != NTL_OK ||
			    used != body_len) {
				return NTL_ERR_FORMAT;
			}
		}
		if (op == 0x01u) { /* add: no entry of that device ID */
			if (find_entry(&h->view, id, &off, &elen)) {
				return NTL_OUTCOME_BAD_STATE;
			}
		} else { /* replace, remove: an entry of that device ID */
			if (!find_entry(&h->view, id, &off, &elen)) {
				return NTL_OUTCOME_BAD_STATE;
			}
		}
	}
	return NTL_OK;
}

/* The entry at *pos of a registry, its device ID and length; advances *pos past
 * it. False at the end of the entries. */
static bool scan_next(const ntl_registry_t *reg, size_t *pos, uint32_t *id,
		      size_t *elen)
{
	size_t p = *pos;
	size_t l;

	if (p + 5u > reg->len) {
		return false;
	}
	l = ntl_registry_entry_len(reg->file[p + 4u]);
	if (l == 0 || p + l > reg->len) {
		return false;
	}
	*id = ntl_get_u32be(reg->file + p);
	*elen = l;
	*pos = p + l;
	return true;
}

/* REQ-R-18: after a commit the store refused, the registry is octet for octet
 * the old one. The store still holds the file of version n — REQ-R-18 makes it
 * the old file or the new one, never a mixture — so the holder reads it back
 * through `reload`. No second copy of the registry is kept in RAM or flash.
 * Without a reload, or when the read fails, there is no registry to serve and
 * the holder is made unusable (REQ-R-1: a device without a valid registry
 * starts no exchange). */
static void undo_failed(ntl_registry_holder_t *h,
			ntl_registry_reload_fn reload, void *ctx)
{
	size_t len = 0;
	ntl_registry_t view;

	if (reload != NULL && reload(ctx, h->buf, h->cap, &len) &&
	    len <= h->cap &&
	    registry_decode(h->buf, len, &view, false) == NTL_OK) {
		h->len = len;
		h->view = view;
		return;
	}
	h->len = 0;
	memset(&h->view, 0, sizeof(h->view));
}

int ntl_registry_holder_apply(ntl_registry_holder_t *h,
			      const ntl_change_t *ch,
			      ntl_registry_commit_fn commit,
			      ntl_registry_reload_fn reload, void *ctx)
{
	ntl_change_iter_t it;
	size_t pos;
	size_t cur_len = 0;
	uint32_t cur_id = 0;
	bool has_cur;
	size_t new_total;
	uint16_t new_count;
	uint8_t op;
	const uint8_t *body;
	size_t body_len;
	uint32_t id;
	int rc;

	if (h == NULL || ch == NULL || h->buf == NULL) {
		return NTL_ERR_PARAM;
	}
	new_total = h->len;
	new_count = h->view.entry_count;

	/* pass A (REQ-R-17 steps 3 and 4, all or nothing): every entry of the
	 * change is possible on the registry of version n, and the file after
	 * the change fits in the buffer. The entries of the change and those of
	 * the registry are walked together, each in ascending device-ID order;
	 * no position is kept (a change holds as many entries as fit in one
	 * payload). */
	ntl_change_iter_init(ch, &it);
	pos = NTL_REGISTRY_HEADER_LEN;
	has_cur = scan_next(&h->view, &pos, &cur_id, &cur_len);
	while (ntl_change_iter_next(&it, &op, &body, &body_len, &id) ==
	       NTL_OK) {
		while (has_cur && cur_id < id) {
			has_cur = scan_next(&h->view, &pos, &cur_id,
					    &cur_len);
		}
		if (op == 0x01u) { /* add: no entry of that device ID */
			if (has_cur && cur_id == id) {
				return NTL_OUTCOME_BAD_STATE;
			}
			new_total += body_len;
			new_count++;
		} else if (op == 0x02u) { /* replace: an entry of it */
			if (!has_cur || cur_id != id) {
				return NTL_OUTCOME_BAD_STATE;
			}
			new_total += body_len - cur_len;
		} else { /* remove: an entry of it */
			if (!has_cur || cur_id != id) {
				return NTL_OUTCOME_BAD_STATE;
			}
			new_total -= cur_len;
			new_count--;
		}
	}
	if (new_total > h->cap) {
		return NTL_ERR_NO_SPACE;
	}

	/* pass B: the entries are applied in ascending device-ID order, each
	 * one a memmove of the tail behind it and the new octets written in
	 * place. One forward pass, no second copy of the registry. */
	ntl_change_iter_init(ch, &it);
	while (ntl_change_iter_next(&it, &op, &body, &body_len, &id) ==
	       NTL_OK) {
		size_t off = NTL_REGISTRY_HEADER_LEN;
		size_t old_len = 0;
		size_t new_len = (op == 0x03u) ? 0u : body_len;

		for (;;) {
			size_t elen;
			uint32_t eid;

			if (off + 5u > h->len) {
				break;
			}
			elen = ntl_registry_entry_len(h->buf[off + 4u]);
			if (elen == 0 || off + elen > h->len) {
				break;
			}
			eid = ntl_get_u32be(h->buf + off);
			if (eid >= id) {
				if (eid == id) {
					old_len = elen;
				}
				break;
			}
			off += elen;
		}
		/* pass A has checked the operation on the same entries */
		if (op != 0x01u && old_len == 0u) {
			undo_failed(h, reload, ctx);
			return NTL_ERR_FORMAT;
		}
		memmove(h->buf + off + new_len, h->buf + off + old_len,
			h->len - (off + old_len));
		if (new_len > 0u) {
			memcpy(h->buf + off, body, new_len);
		}
		h->len = h->len - old_len + new_len;
	}
	ntl_put_u16be(h->buf + 6u, ch->to_version);
	ntl_put_u16be(h->buf + 8u, new_count);
	/* The keys were all checked before: the held ones when the registry was
	 * loaded or changed, the new ones by ntl_registry_check_change.
	 * Checking them again costs about 10 ms per entry for every change. */
	rc = registry_decode(h->buf, h->len, &h->view, false);
	if (rc != NTL_OK) {
		undo_failed(h, reload, ctx);
		return rc;
	}
	if (commit != NULL &&
	    !commit(ctx, h->buf, h->len, ch->to_version, ch->raw,
		    ch->raw_len)) {
		/* REQ-R-18: the store refused; it still holds version n */
		undo_failed(h, reload, ctx);
		return NTL_OUTCOME_BAD_STATE;
	}
	return NTL_OK;
}

int ntl_registry_apply_list(ntl_registry_holder_t *h,
			    const uint8_t platform_pub33[NTL_REGISTRY_KEY_LEN],
			    const uint8_t *list, size_t list_len,
			    ntl_registry_commit_fn commit,
			    ntl_registry_reload_fn reload, void *ctx,
			    size_t *applied, size_t *list_used)
{
	size_t off = 0;
	size_t n = 0;
	int rc = NTL_OK;

	if (applied != NULL) {
		*applied = 0;
	}
	if (list_used != NULL) {
		*list_used = 0;
	}
	if (h == NULL || platform_pub33 == NULL ||
	    (list == NULL && list_len != 0)) {
		return NTL_ERR_PARAM;
	}
	while (off < list_len) {
		ntl_change_t ch;

		rc = ntl_change_parse(list + off, list_len - off, &ch);
		if (rc != NTL_OK) {
			rc = NTL_OUTCOME_BAD_STATE;
			break;
		}
		/* REQ-R-15: after the k entries and the signature nothing else
		 * belongs to the change; what follows must be another change.
		 * A count that does not agree with the octets leaves a rest
		 * that is not one. */
		if (off + ch.raw_len < list_len) {
			ntl_change_t next;

			if (ntl_change_parse(list + off + ch.raw_len,
					     list_len - off - ch.raw_len,
					     &next) != NTL_OK) {
				rc = NTL_OUTCOME_BAD_STATE;
				break;
			}
		}
		rc = ntl_registry_check_change(h, platform_pub33, &ch);
		if (rc != NTL_OK) {
			break;
		}
		rc = ntl_registry_holder_apply(h, &ch, commit, reload, ctx);
		if (rc != NTL_OK) {
			break;
		}
		off += ch.raw_len;
		n++;
	}
	if (applied != NULL) {
		*applied = n;
	}
	if (list_used != NULL) {
		*list_used = off;
	}
	return rc;
}

int ntl_changes_select(const uint8_t *list, size_t list_len,
		       uint16_t from_version, uint16_t to_version,
		       size_t max_octets, const uint8_t **out, size_t *out_len)
{
	size_t off = 0;
	size_t total = 0;
	bool started = false;
	uint16_t last_to = from_version;

	if (out == NULL || out_len == NULL ||
	    (list == NULL && list_len != 0)) {
		return NTL_ERR_PARAM;
	}
	*out = NULL;
	*out_len = 0;
	if (from_version == to_version) {
		return NTL_OK; /* nothing missing */
	}
	while (off < list_len) {
		ntl_change_t ch;
		int rc = ntl_change_parse(list + off, list_len - off, &ch);

		if (rc != NTL_OK) {
			break;
		}
		if (!started) {
			if (ch.from_version == from_version) {
				if (ch.to_version != (uint16_t)(from_version + 1u)) {
					break;
				}
				if (ch.raw_len > max_octets) {
					break;
				}
				started = true;
				*out = list + off;
				total = ch.raw_len;
				last_to = ch.to_version;
			}
		} else {
			if (last_to == to_version) {
				break;
			}
			if (ch.from_version != last_to ||
			    ch.to_version != (uint16_t)(last_to + 1u) ||
			    total + ch.raw_len > max_octets) {
				break;
			}
			total += ch.raw_len;
			last_to = ch.to_version;
		}
		off += ch.raw_len;
	}
	*out_len = total;
	if (!started) {
		*out = NULL;
	}
	return NTL_OK;
}
