/* Module: kernel::efs
 * Purpose: Resolve EFS recipient keys in the caller's Linux keyrings.
 * Created: 2026-12-01
 * Architecture: The Rust stream engine supplies a certificate fingerprint and
 * encrypted FEK. The kernel asymmetric key type performs the private operation.
 */
// SPDX-License-Identifier: GPL-2.0-only
#include <linux/cred.h>
#include <linux/key.h>
#include <linux/key-type.h>
#include <linux/keyctl.h>
#include <linux/uuid.h>
#include <linux/random.h>
#include <keys/user-type.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <keys/asymmetric-type.h>
#if __has_include(<linux/unaligned.h>)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif

#define EFS_SHA1_BYTES 20
#define EFS_AES_BYTES 32
#define EFS_KEY_HEADER 16
#define EFS_ALGORITHM_OFFSET 8
#define EFS_AES256 0x6610
#define EFS_3DES 0x6603
#define EFS_3DES_BYTES 24
#define EFS_DESX 0x6604
#define EFS_DESX_BYTES 16
#define EFS_RSA_MAX 1024

int ntfs_rs_efs_wrap(u8 *id, u8 *hash, u8 *wrapped, size_t capacity);
void *ntfs_rs_encoded_alloc(size_t size);
void ntfs_rs_encoded_free(void *data, size_t size);
u32 ntfs_rs_efs_unwrap(const u8 *hash, const u8 *wrapped, size_t length, u8 *out);

void *ntfs_rs_encoded_alloc(size_t size)
{
    return kvzalloc(size, GFP_NOFS);
}

void ntfs_rs_encoded_free(void *data, size_t size)
{
    memzero_explicit(data, size);
    kvfree(data);
}

u32 ntfs_rs_efs_unwrap(const u8 *hash, const u8 *wrapped, size_t length, u8 *out)
{
#if IS_REACHABLE(CONFIG_ASYMMETRIC_KEY_TYPE)
    static const key_serial_t rings[] = { KEY_SPEC_PROCESS_KEYRING, KEY_SPEC_USER_KEYRING };
    char name[sizeof("slate-efs:") + 2 * EFS_SHA1_BYTES];
    unsigned int i;
    u32 algorithm = 0;
    u8 *buf, *result;
    size_t j;

    if (length < EFS_KEY_HEADER + EFS_AES_BYTES || length > EFS_RSA_MAX)
        return false;
    snprintf(name, sizeof(name), "slate-efs:%*phN", EFS_SHA1_BYTES, hash);
    buf = kzalloc(length * 2, GFP_NOFS);
    if (!buf)
        return false;
    result = buf + length;
    for (j = 0; j < length; j++)
        buf[j] = wrapped[length - j - 1];
    for (i = 0; i < ARRAY_SIZE(rings) && !algorithm; i++) {
        struct kernel_pkey_params params = {
            .encoding = "pkcs1", .in_len = length, .out_len = length,
            .op = kernel_pkey_decrypt,
        };
        key_ref_t ref, ring = lookup_user_key(rings[i], 0, KEY_NEED_SEARCH);
        int size;

        if (IS_ERR(ring))
            continue;
        ref = keyring_search(ring, &key_type_asymmetric, name, false);
        key_ref_put(ring);
        if (IS_ERR(ref))
            continue;
        params.key = key_ref_to_ptr(ref);
        down_read(&params.key->sem);
        if (uid_eq(params.key->uid, current_fsuid()) && !key_validate(params.key)) {
            size = key_type_asymmetric.asym_eds_op(&params, buf, result);
            if (size > EFS_KEY_HEADER && size <= EFS_KEY_HEADER + EFS_AES_BYTES &&
                get_unaligned_le32(result) == size - EFS_KEY_HEADER) {
                u32 id = get_unaligned_le32(result + EFS_ALGORITHM_OFFSET);
                if ((id == EFS_AES256 && size == EFS_KEY_HEADER + EFS_AES_BYTES) ||
                    (id == EFS_3DES && size == EFS_KEY_HEADER + EFS_3DES_BYTES) ||
                    (id == EFS_DESX && size == EFS_KEY_HEADER + EFS_DESX_BYTES)) {
                    memcpy(out, result + EFS_KEY_HEADER, size - EFS_KEY_HEADER);
                    algorithm = id;
                }
            }
        }
        up_read(&params.key->sem);
        key_ref_put(ref);
    }
    kfree_sensitive(buf);
    return algorithm;
#else
    return false;
#endif
}

/* The selector and recipient key both belong to the creating fsuid. A stale
 * selector cannot fall back to a different user's certificate. */
int ntfs_rs_efs_wrap(u8 *id, u8 *hash, u8 *wrapped, size_t capacity)
{
#if IS_REACHABLE(CONFIG_ASYMMETRIC_KEY_TYPE)
    key_ref_t ring, selector, recipient;
    struct key *key;
    const struct user_key_payload *payload;
    struct kernel_pkey_query query = {};
    u8 *fek, *ciphertext;
    struct kernel_pkey_params params = {
        .encoding = "pkcs1", .op = kernel_pkey_encrypt,
        .in_len = EFS_KEY_HEADER + EFS_AES_BYTES,
    };
    char name[sizeof("slate-efs:") + 2 * EFS_SHA1_BYTES];
    int n = -ENOKEY;
    size_t i;
    if (capacity != EFS_RSA_MAX)
        return -EINVAL;
    ring = lookup_user_key(KEY_SPEC_USER_KEYRING, 0, KEY_NEED_SEARCH);
    if (IS_ERR(ring))
        return -ENOKEY;
    selector = keyring_search(ring, &key_type_user, "slate-efs-default", false);
    if (IS_ERR(selector))
        goto out_ring;
    key = key_ref_to_ptr(selector);
    down_read(&key->sem);
    payload = user_key_payload_locked(key);
    if (uid_eq(key->uid, current_fsuid()) && !key_validate(key) && payload &&
        payload->datalen == EFS_SHA1_BYTES) {
        memcpy(hash, payload->data, EFS_SHA1_BYTES);
        n = 0;
    }
    up_read(&key->sem);
    key_ref_put(selector);
    if (n)
        goto out_ring;
    snprintf(name, sizeof(name), "slate-efs:%*phN", EFS_SHA1_BYTES, hash);
    recipient = keyring_search(ring, &key_type_asymmetric, name, false);
    if (IS_ERR(recipient)) {
        n = -ENOKEY;
        goto out_ring;
    }
    /* The asymmetric API builds scatterlists. Both buffers must have a
     * direct physical mapping, including on VMAP_STACK kernels. */
    fek = kzalloc(params.in_len + capacity, GFP_NOFS);
    if (!fek) {
        key_ref_put(recipient);
        n = -ENOMEM;
        goto out_ring;
    }
    ciphertext = fek + params.in_len;
    params.key = key_ref_to_ptr(recipient);
    down_read(&params.key->sem);
    n = -ENOKEY;
    if (uid_eq(params.key->uid, current_fsuid()) && !key_validate(params.key) &&
        !key_type_asymmetric.asym_query(&params, &query) && query.max_enc_size && query.max_enc_size <= capacity) {
        params.out_len = query.max_enc_size;
        put_unaligned_le32(EFS_AES_BYTES, fek);
        put_unaligned_le32(EFS_AES_BYTES, fek + sizeof(u32));
        put_unaligned_le32(EFS_AES256, fek + EFS_ALGORITHM_OFFSET);
        get_random_bytes(fek + EFS_KEY_HEADER, EFS_AES_BYTES);
        n = key_type_asymmetric.asym_eds_op(&params, fek, ciphertext);
    }
    up_read(&params.key->sem);
    key_ref_put(recipient);
    if (n > 0 && n <= capacity) {
        for (i = 0; i < n; i++)
            wrapped[i] = ciphertext[n - 1 - i];
        generate_random_guid(id);
    }
    kfree_sensitive(fek);
out_ring:
    key_ref_put(ring);
    return n;
#else
    return -EOPNOTSUPP;
#endif
}
