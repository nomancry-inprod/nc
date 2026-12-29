#include "nc_stack.h"

static int g_passed = 0;

#define CHECK(cond, msg) do {                                                \
    if (!(cond)) {                                                           \
        fprintf(stderr, "FAIL: %s (%s:%d)\n", (msg), __FILE__, __LINE__);    \
        return 1;                                                            \
    }                                                                        \
    g_passed++;                                                              \
} while (0)

static int test_sdk_meta(void) {
    char buf[512];
    int n;

    CHECK(strcmp(nc_stack_version(), "nc-stack-1.1.0") == 0,
          "stack version mismatch");
    CHECK(nc_stack_module_count() == 54,
          "expected 54 enabled headers (nc_rt.h + 53 standalone)");
    CHECK(nc_stack_capabilities_json(NULL, 16) == -1,
          "capabilities_json NULL guard");
    CHECK(nc_stack_capabilities_json(buf, 8) == -1,
          "capabilities_json truncation guard");

    n = nc_stack_capabilities_json(buf, sizeof(buf));
    CHECK(n > 0 && (size_t)n < sizeof(buf), "capabilities_json succeeds");
    CHECK(strstr(buf, "\"version\":\"nc-stack-1.1.0\"") != NULL,
          "capabilities_json has version");
    CHECK(strstr(buf, "\"modules\":54") != NULL,
          "capabilities_json has modules count");
    CHECK(strstr(buf, "\"network\":true") != NULL &&
          strstr(buf, "\"storage\":true") != NULL &&
          strstr(buf, "\"auth\":true") != NULL &&
          strstr(buf, "\"messaging\":true") != NULL &&
          strstr(buf, "\"observability\":true") != NULL &&
          strstr(buf, "\"fintech\":true") != NULL,
          "capabilities_json lists all enabled subsystems");
    printf("capabilities: %s\n", buf);
    return 0;
}

static int test_lsm_kv(void) {
    nc_lsm_memtable_t mt;
    const uint8_t key[] = "wave8";
    const uint8_t val[] = "stack-sdk";
    const uint8_t *out_val = NULL;
    size_t out_len = 0;
    uint64_t out_seq = 0;
    uint8_t out_op = 0;
    nc_lsm_status_t st;

    nc_lsm_memtable_init(&mt);
    st = nc_lsm_memtable_put(&mt, key, 5, val, 9, 1);
    CHECK(st == NC_LSM_OK, "lsm put ok");
    st = nc_lsm_memtable_get(&mt, key, 5, &out_val, &out_len, &out_seq, &out_op);
    CHECK(st == NC_LSM_OK && out_len == 9 && memcmp(out_val, val, 9) == 0 && out_seq == 1,
          "lsm get matches put");
    nc_lsm_memtable_free(&mt);
    return 0;
}

static int test_tsdb(void) {
    nc_tsdb_chunk_t chunk;
    nc_tsdb_decoder_t dec;
    int64_t ts = 0;
    double v = 0.0;
    int rc;

    rc = nc_tsdb_chunk_init(&chunk, 64);
    CHECK(rc == NC_TSDB_OK, "tsdb chunk init");
    CHECK(nc_tsdb_chunk_append(&chunk, 1000, 42.5) == NC_TSDB_OK, "tsdb append 1");
    CHECK(nc_tsdb_chunk_append(&chunk, 1060, 43.0) == NC_TSDB_OK, "tsdb append 2");
    CHECK(nc_tsdb_chunk_append(&chunk, 1120, 43.0) == NC_TSDB_OK, "tsdb append 3");

    rc = nc_tsdb_decoder_init(&dec, &chunk);
    CHECK(rc == NC_TSDB_OK, "tsdb decoder init");
    CHECK(nc_tsdb_decoder_next(&dec, &ts, &v) == NC_TSDB_OK && ts == 1000 && v == 42.5,
          "tsdb decode 1");
    CHECK(nc_tsdb_decoder_next(&dec, &ts, &v) == NC_TSDB_OK && ts == 1060 && v == 43.0,
          "tsdb decode 2");
    CHECK(nc_tsdb_decoder_next(&dec, &ts, &v) == NC_TSDB_OK && ts == 1120 && v == 43.0,
          "tsdb decode 3");
    nc_tsdb_chunk_destroy(&chunk);
    return 0;
}

static int test_geo(void) {
    /* Bangkok to Chiang Mai is roughly 580-590 km. */
    double d = nc_geo_distance_m(13.7563, 100.5018, 18.7883, 98.9853);
    CHECK(d > 570000.0 && d < 610000.0, "geo distance BKK->CNX in range");
    return 0;
}

static int test_ledger(void) {
    nc_ledger_t ledger;
    nc_ledger_leg_input_t legs[2];
    nc_money_t bal;
    uint64_t entry_id = 0;

    nc_ledger_init(&ledger);
    CHECK(nc_ledger_create_account(&ledger, "cash", "Cash",
              NC_LEDGER_ASSET, "USD", 2, false) == NC_LEDGER_OK,
          "ledger create cash");
    CHECK(nc_ledger_create_account(&ledger, "rev", "Revenue",
              NC_LEDGER_REVENUE, "USD", 2, false) == NC_LEDGER_OK,
          "ledger create revenue");

    legs[0].account_id = "cash";
    legs[0].side = NC_LEDGER_DEBIT;
    legs[0].amount.amount_minor = 10000;
    legs[0].amount.currency[0] = 'U';
    legs[0].amount.currency[1] = 'S';
    legs[0].amount.currency[2] = 'D';
    legs[0].amount.currency[3] = '\0';
    legs[0].amount.scale = 2;

    legs[1].account_id = "rev";
    legs[1].side = NC_LEDGER_CREDIT;
    legs[1].amount = legs[0].amount;

    CHECK(nc_ledger_post_entry(&ledger, "idem-1", "sale", 1700000000000LL,
              legs, 2, &entry_id) == NC_LEDGER_OK,
          "ledger post balanced entry");
    CHECK(nc_ledger_get_balance(&ledger, "cash", &bal) == NC_LEDGER_OK &&
          bal.amount_minor == 10000,
          "ledger cash balance == 10000");
    nc_ledger_free(&ledger);
    return 0;
}

static int test_bm25(void) {
    nc_bm25_index_t idx;
    nc_bm25_result_t res[4];
    int n;

    CHECK(nc_bm25_init(&idx) == NC_BM25_OK, "bm25 init");
    CHECK(nc_bm25_add_doc(&idx, 1, "nc unified c99 runtime sdk") == NC_BM25_OK,
          "bm25 add doc 1");
    CHECK(nc_bm25_add_doc(&idx, 2, "weather forecast sunny afternoon") == NC_BM25_OK,
          "bm25 add doc 2");
    n = nc_bm25_search(&idx, "runtime sdk", NC_BM25_MODE_AND, res, 4);
    CHECK(n == 1 && res[0].doc_id == 1, "bm25 search matched doc 1");
    nc_bm25_free(&idx);
    return 0;
}

static int test_webauthn(void) {
    const uint8_t in[] = "nc-wa";
    char enc[32];
    uint8_t dec[32];
    size_t enc_len = 0, dec_len = 0;

    CHECK(nc_wa_base64url_encode(in, 9, enc, sizeof(enc), &enc_len) == NC_WA_OK,
          "webauthn b64url encode");
    CHECK(nc_wa_base64url_decode(enc, enc_len, dec, sizeof(dec), &dec_len) == NC_WA_OK,
          "webauthn b64url decode");
    CHECK(dec_len == 9 && memcmp(dec, in, 9) == 0, "webauthn b64url roundtrip");
    return 0;
}

static int test_quic_h3(void) {
    uint8_t buf[16];
    size_t wlen = 0, rlen = 0;
    uint64_t val = 0;

    CHECK(nc_quic_varint_encode(15293ULL, buf, sizeof(buf), &wlen) == NC_QUIC_OK,
          "quic varint encode");
    CHECK(nc_quic_varint_decode(buf, wlen, &val, &rlen) == NC_QUIC_OK &&
          val == 15293ULL && rlen == wlen,
          "quic varint roundtrip");
    CHECK(nc_quic_frame_ping_encode(buf, sizeof(buf), &wlen) == NC_QUIC_OK && wlen == 1,
          "quic ping frame encode");
    return 0;
}

static int test_raft(void) {
    nc_raft_node_t node;
    nc_raft_config_t cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.node_id = 1;
    cfg.cluster_size = 3;
    cfg.election_timeout_ticks = 10;
    cfg.heartbeat_interval_ticks = 3;
    CHECK(nc_raft_init(&node, &cfg) == NC_RAFT_OK, "raft init");
    CHECK(node.role == NC_RAFT_FOLLOWER && node.current_term == 0,
          "raft starts as follower term 0");
    return 0;
}

static int test_jwt(void) {
    const uint8_t payload[] = "{\"sub\":\"u1\"}";
    char b64[64];
    uint8_t out[64];
    size_t b64_len = 0, out_len = 0;

    CHECK(nc_jwt_base64url_encode(payload, 12, b64, sizeof(b64), &b64_len) == NC_JWT_OK,
          "jwt b64url encode");
    CHECK(nc_jwt_base64url_decode(b64, b64_len, out, sizeof(out), &out_len) == NC_JWT_OK,
          "jwt b64url decode");
    CHECK(out_len == 12 && memcmp(out, payload, 12) == 0, "jwt b64url roundtrip");
    return 0;
}

static int test_router(void) {
    CHECK(nc_http_route_match("/users/:id/posts", "/users/42/posts"),
          "router matches parameterized path");
    CHECK(!nc_http_route_match("/users/:id/posts", "/admin/42/posts"),
          "router rejects mismatched path");
    return 0;
}

static int test_compress(void) {
    const uint8_t src[] = "nc-nc-nc-nc-compress-compress-compress";
    size_t src_len = sizeof(src) - 1;
    uint8_t comp[128];
    uint8_t decomp[128];
    size_t comp_len = 0, decomp_len = 0;

    CHECK(nc_cmp_lz4_compress(src, src_len, comp, sizeof(comp), &comp_len) == NC_CMP_OK,
          "lz4 compress");
    CHECK(nc_cmp_lz4_decompress(comp, comp_len, decomp, sizeof(decomp), &decomp_len) == NC_CMP_OK,
          "lz4 decompress");
    CHECK(decomp_len == src_len && memcmp(decomp, src, src_len) == 0,
          "lz4 roundtrip");
    return 0;
}

static int test_consistent_hash(void) {
    nc_chash_ring_t ring;
    const char *node = NULL;

    CHECK(nc_chash_ring_init(&ring, 32) == NC_CHASH_OK, "chash init");
    CHECK(nc_chash_ring_add(&ring, "node-a", 1) == NC_CHASH_OK, "chash add node-a");
    CHECK(nc_chash_ring_add(&ring, "node-b", 1) == NC_CHASH_OK, "chash add node-b");
    CHECK(nc_chash_ring_get_str(&ring, "session:1234", &node) == NC_CHASH_OK && node != NULL,
          "chash get node");
    CHECK(strcmp(node, "node-a") == 0 || strcmp(node, "node-b") == 0,
          "chash returned valid node");
    nc_chash_ring_free(&ring);
    return 0;
}

int main(void) {
    if (test_sdk_meta() != 0) return 1;
    if (test_lsm_kv() != 0) return 1;
    if (test_tsdb() != 0) return 1;
    if (test_geo() != 0) return 1;
    if (test_ledger() != 0) return 1;
    if (test_bm25() != 0) return 1;
    if (test_webauthn() != 0) return 1;
    if (test_quic_h3() != 0) return 1;
    if (test_raft() != 0) return 1;
    if (test_jwt() != 0) return 1;
    if (test_router() != 0) return 1;
    if (test_compress() != 0) return 1;
    if (test_consistent_hash() != 0) return 1;
    printf("PASS: %d checks across nc_stack.h (all 7 waves)\n", g_passed);
    return 0;
}
