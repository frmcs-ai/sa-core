/* Copyright (c) 2026 MakeMyTechnology. All rights reserved. */
/* upf_session_table.c — Session table backed by rte_hash
 *
 * Uses DPDK cuckoo hash with lock-free reader-writer concurrency.
 * Sessions are stored in a pre-allocated array; hash maps key → index.
 */

#include <stdlib.h>
#include <string.h>
#include <rte_hash.h>
#include <rte_jhash.h>
#include <rte_malloc.h>
#include <rte_log.h>

#include "upf_session_table.h"

#define RTE_LOGTYPE_UPF RTE_LOGTYPE_USER1

static struct rte_hash *session_hash = NULL;
static upf_session_t  *session_pool = NULL;
static uint32_t        session_count = 0;

/* Deferred-free ring for the session_hash, which is created with
 * RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY_LF. rte_hash_del_key only marks
 * the slot freed; rte_hash_free_key_with_position actually returns it
 * to the free-list. We must not free immediately because pkt_io
 * readers (process_ul_packet / process_dl_packet) may have already
 * resolved a position via rte_hash_lookup and still be in their
 * upf_session_get → use window. Holding N=64 freed positions before
 * each is reclaimed gives readers grace equal to N session deletions
 * — far more than a single packet's lookup window. Same pattern as
 * upf_pkt_io.c's teid_deferred / ueip_deferred rings.
 *
 * Spec ground: TS 29.244 v19.5.0 §7.5.6 PFCP Session Deletion — the
 * UP function "shall delete the PFCP session". With LF mode that
 * requires the explicit free, otherwise the slot is permanently
 * deferred and the table eventually rejects new sessions. */
/* Depth: see upf_pkt_io.c DEFERRED_FREE_DEPTH for rationale. Same
 * Run 4 cascade super-linearity applied here (session_hash holds the
 * primary session-key→pool slot mapping; deletion releases via the
 * deferred-free ring). 256 covers 128-UE concurrent cascade without
 * forcing synchronous frees. */
#define SESSION_DEFERRED_DEPTH 256
typedef struct {
    int32_t  position;
    bool     valid;
} session_deferred_slot_t;

static session_deferred_slot_t session_deferred[SESSION_DEFERRED_DEPTH];
static unsigned                session_deferred_idx = 0;

static void make_key(upf_session_key_t *key, const char *imsi, uint8_t pdu_session_id)
{
    memset(key, 0, sizeof(*key));
    strncpy(key->imsi, imsi, sizeof(key->imsi) - 1);
    key->pdu_session_id = pdu_session_id;
}

int upf_session_table_init(void)
{
    struct rte_hash_parameters params = {
        .name = "upf_session_table",
        .entries = g_upf_max_sessions,
        .key_len = sizeof(upf_session_key_t),
        .hash_func = rte_jhash,
        .hash_func_init_val = 0,
        .socket_id = 0,
        /* EXT_TABLE (extendable buckets) is REQUIRED for the table to
         * actually hold `entries` sessions. Without it, DPDK's cuckoo
         * hash rejects an insert (rte_hash_add_key < 0) as soon as a
         * key's two candidate buckets are both full — which happens
         * probabilistically well BEFORE the table reaches `entries`
         * (~90-95% practical fill). At 10K sessions on one UPF this
         * surfaced as ~3.3% of establishments failing with "Failed to
         * add session to hash" (session_count was still < the cap, so
         * the app-level gate never fired) → CommitSession returned NULL
         * → those UEs' PDU sessions never reached ACTIVE. Extendable
         * buckets chain the overflow so the table fills to 100% of
         * `entries` without early-collision failures. It composes with
         * RW_CONCURRENCY_LF (the only create-time exclusion is
         * RW_CONCURRENCY vs RW_CONCURRENCY_LF) and does NOT change the
         * key-store index range [0, entries] — so session_pool and the
         * g_upf_max_sessions-sized meter arrays keyed by session_idx
         * stay correctly bounded. */
        .extra_flag = RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY_LF |
                      RTE_HASH_EXTRA_FLAGS_EXT_TABLE,
    };

    session_hash = rte_hash_create(&params);
    if (!session_hash) {
        RTE_LOG(ERR, UPF, "Failed to create session hash table\n");
        return -1;
    }

    /* rte_hash internally allocates num_key_slots = entries + 1, so
     * rte_hash_add_key can return indices in [0, entries]. Allocate
     * one extra session to avoid out-of-bounds access. */
    session_pool = rte_zmalloc("upf_sessions",
                                sizeof(upf_session_t) * (g_upf_max_sessions + 1),
                                RTE_CACHE_LINE_SIZE);
    if (!session_pool) {
        RTE_LOG(ERR, UPF, "Failed to allocate session pool\n");
        rte_hash_free(session_hash);
        session_hash = NULL;
        return -1;
    }

    session_count = 0;
    RTE_LOG(INFO, UPF, "Session table initialized (max %u sessions)\n",
            g_upf_max_sessions);
    return 0;
}

void upf_session_table_destroy(void)
{
    if (session_pool) {
        rte_free(session_pool);
        session_pool = NULL;
    }
    if (session_hash) {
        rte_hash_free(session_hash);
        session_hash = NULL;
    }
    session_count = 0;
}

upf_session_t *upf_session_create(const char *imsi, uint8_t pdu_session_id)
{
    if (!session_hash || !session_pool) return NULL;
    if (session_count >= g_upf_max_sessions) return NULL;

    upf_session_key_t key;
    make_key(&key, imsi, pdu_session_id);

    /* TS 29.244 §7.5.2: a Session Establishment for an IMSI/PSI that
     * already holds a live session is an implicit re-establishment. The
     * prior session is stale — it survived an unclean release (a UE/gNB
     * restart the SMF never tore down with a Session Deletion), so the
     * datapath still carries its old TEIDs/FARs. Reset it fresh rather
     * than returning NULL: a NULL here aborts CommitSession BEFORE the
     * new PDR/FAR/TEID install, leaving the dataplane with the stale
     * rules — the UPF then receives the new UL GTP-U but has no matching
     * PDR and silently drops it (no mmttun egress, no reply). Mirrors the
     * idempotent find-or-alloc override the PDR/FAR/QER paths already
     * implement for re-Create across §7.5.2 / §7.5.4.
     *
     * Reset IN PLACE, do NOT delete-then-re-add. The prior code called
     * upf_session_delete() and then rte_hash_add_key() to obtain a fresh
     * index. But if that re-add transiently failed (hash pressure or
     * deferred-free lag under load), the session was left DELETED-not-
     * recreated: the C datapath then had no session while the SMF/Go
     * handler still believed one existed. The follow-on DL Session
     * Modification's UpdateFAR then hit a SILENT session-not-found
     * (upf_session_get → NULL) and the UE downlink was black-holed —
     * the intermittent PDU-never-ACTIVE tail seen at 10K scale (~3.3%).
     * Resetting the existing slot keeps the hash entry (stable index)
     * and has no destroy-then-fail window. */
    int32_t idx = rte_hash_lookup(session_hash, &key);
    if (idx >= 0) {
        RTE_LOG(WARNING, UPF,
                "Session already exists: %s/%u — resetting in place "
                "(implicit re-establishment)\n", imsi, pdu_session_id);
        upf_session_t *sess = &session_pool[idx];
        /* Drop any DL packets buffered against the stale session. */
        if (sess->dl_buf) {
            free(sess->dl_buf);
            sess->dl_buf = NULL;
        }
        memset(sess, 0, sizeof(*sess));
        strncpy(sess->imsi, imsi, sizeof(sess->imsi) - 1);
        sess->pdu_session_id = pdu_session_id;
        sess->sd = 0xFFFFFF;  /* default: not set */
        sess->session_idx = (uint32_t)idx;  /* Index into meter arrays */
        sess->active = true;
        /* session_count unchanged — a reuse, not a new hash entry. */
        RTE_LOG(INFO, UPF, "Session reset: %s/%u (idx=%d, total=%u)\n",
                imsi, pdu_session_id, idx, session_count);
        return sess;
    }

    /* Add to hash — DPDK assigns the index */
    idx = rte_hash_add_key(session_hash, &key);
    if (idx < 0) {
        RTE_LOG(ERR, UPF, "Failed to add session to hash: %s/%u\n", imsi, pdu_session_id);
        return NULL;
    }

    upf_session_t *sess = &session_pool[idx];
    memset(sess, 0, sizeof(*sess));
    strncpy(sess->imsi, imsi, sizeof(sess->imsi) - 1);
    sess->pdu_session_id = pdu_session_id;
    sess->sd = 0xFFFFFF;  /* default: not set */
    sess->session_idx = (uint32_t)idx;  /* Index into meter arrays */
    sess->active = true;
    session_count++;

    RTE_LOG(INFO, UPF, "Session created: %s/%u (idx=%d, total=%u)\n",
            imsi, pdu_session_id, idx, session_count);
    return sess;
}

upf_session_t *upf_session_get(const char *imsi, uint8_t pdu_session_id)
{
    if (!session_hash || !session_pool) return NULL;

    upf_session_key_t key;
    make_key(&key, imsi, pdu_session_id);

    int32_t idx = rte_hash_lookup(session_hash, &key);
    if (idx < 0) return NULL;

    upf_session_t *sess = &session_pool[idx];
    return sess->active ? sess : NULL;
}

int upf_session_delete(const char *imsi, uint8_t pdu_session_id)
{
    if (!session_hash || !session_pool) return -1;

    upf_session_key_t key;
    make_key(&key, imsi, pdu_session_id);

    int32_t idx = rte_hash_lookup(session_hash, &key);
    if (idx < 0) return -1;

    /* Free DL packet buffer if allocated */
    if (session_pool[idx].dl_buf) {
        free(session_pool[idx].dl_buf);
        session_pool[idx].dl_buf = NULL;
    }

    /* Mark inactive BEFORE removing from the hash so a reader that has
     * already resolved `idx` via rte_hash_lookup sees active=false on
     * its follow-on upf_session_get and bails safely. */
    session_pool[idx].active = false;

    int32_t pos = rte_hash_del_key(session_hash, &key);

    /* LF mode: del marks the slot, free actually releases. Defer N
     * deletions before reclaim so any in-flight reader has exited the
     * lookup→use window. */
    if (pos >= 0) {
        session_deferred_slot_t *slot = &session_deferred[session_deferred_idx];
        if (slot->valid) {
            rte_hash_free_key_with_position(session_hash, slot->position);
        }
        slot->position = pos;
        slot->valid    = true;
        session_deferred_idx = (session_deferred_idx + 1u) % SESSION_DEFERRED_DEPTH;
    }

    if (session_count > 0) session_count--;

    RTE_LOG(INFO, UPF, "Session deleted: %s/%u (total=%u)\n",
            imsi, pdu_session_id, session_count);
    return 0;
}

uint32_t upf_session_count(void)
{
    return session_count;
}

uint32_t upf_session_for_each(upf_session_visit_fn visit, void *arg)
{
    if (!session_hash || !session_pool || !visit) return 0;

    const void *key = NULL;
    void *data = NULL;
    uint32_t next = 0;
    uint32_t visited = 0;
    int32_t position;
    while ((position = rte_hash_iterate(session_hash, &key, &data, &next)) >= 0) {
        (void)key;
        (void)data;
        if ((uint32_t)position > g_upf_max_sessions) continue;
        upf_session_t *sess = &session_pool[position];
        if (!__atomic_load_n(&sess->active, __ATOMIC_ACQUIRE)) continue;
        visit(sess, arg);
        visited++;
    }
    return visited;
}
