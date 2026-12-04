#include "platform_if/platform.h"
#include "protocol/protocol.h"
#include "session/policy.h"
#include "test.h"
#include "dynamic_protocol.inc"

static void platform_uses_dynamic(void)
{
#ifdef __ANDROID__
    CHECK(na_platform_uses_dynamic());
#else
    CHECK(!na_platform_uses_dynamic());
#endif
}

static void local_time(void)
{
    static const struct { uint64_t low, high; const char* encoded; } samples[] = {
        {26908445, 26915555, "0000000k8"}, {27207112, 27214222, "0000000kb"},
        {27512889, 27519999, "0000000lM"}, {27811556, 27818666, "0000000m7"},
        {28110223, 28117333, "0000000ma"}, {28408889, 28415999, "0000000nK"},
        {28714667, 28721777, "0000000o6"}, {29013334, 29020444, "0000000o`"},
        {37063112, 37070222, "0000001AL"}, {37368889, 37375999, "0000001B7"},
        {37667556, 37674666, "0000001Ba"}
    };
    char out[10];
    for (size_t i = 0; i < sizeof(samples) / sizeof(*samples); ++i) {
        na_local_time_from_ms(samples[i].low, out);
        CHECK(strcmp(out, samples[i].encoded) == 0);
        na_local_time_from_ms(samples[i].high, out);
        CHECK(strcmp(out, samples[i].encoded) == 0);
        na_local_time_from_ms(samples[i].low - 1, out);
        CHECK(strcmp(out, samples[i].encoded) != 0);
        na_local_time_from_ms(samples[i].high + 1, out);
        CHECK(strcmp(out, samples[i].encoded) != 0);
    }
    na_local_time_from_ms(26908000, out);
    CHECK(strcmp(out, "0000000k7") == 0);
    na_local_time_from_ms(0, out);
    CHECK(strcmp(out, "000000000") == 0);
    na_local_time_from_ms(UINT64_MAX, out);
    CHECK(strcmp(out, "9=d_6YnnM") == 0);
}

#define OPEN "<?xml version=\"1.0\" encoding=\"utf-8\"?><request>\n"
#define END "</request>"
#define TIME "<local-time>00000000&lt;</local-time>\n"
#define TICKET "<ticket>T</ticket>\n"
#define ID "<client-id>ID</client-id>\n<user-agent>CCTP/WinSVR3/1052</user-agent>\n"
#define ADDRS "<mac>M</mac>\n<ipv6></ipv6>\n<ipv4>V</ipv4>\n"

static void xml(void)
{
    const na_values_t input = {
        .local_time = "00000000<", .gwip = "G", .mac = "M", .ipv4 = "V",
        .client_id = "ID", .host_name = "h&<>\"'", .ticket = "T", .passwd = "P",
        .userid = "U", .excheck_args = "<hello>1</hello><conn>2</conn>", .reason = "1"
    };
    static const char* const paths[] = {"/ticket.cgi", "/auth.cgi", "/state.cgi", "/keep.cgi", "/term.cgi"};
    static const char* const gold[] = {
        OPEN "<ostag>Windows 11(26300),64 bit </ostag>\n" TIME "<gwip>G</gwip>\n" ADDRS ID
            "<host-name>h&amp;&lt;&gt;&quot;&apos;</host-name>\n" END,
        OPEN TIME TICKET "<passwd>P</passwd>\n<userid>U</userid>\n" ID END,
        OPEN TIME TICKET ID END,
        OPEN TIME "<excheck-args><hello>1</hello><conn>2</conn></excheck-args>\n" ADDRS TICKET ID END,
        OPEN "<reason>1</reason>\n" TIME TICKET ID END
    };
    for (size_t i = 0; i < sizeof(paths) / sizeof(*paths); ++i) {
        CHECK(strcmp(na_endpoint_path((na_endpoint_t)i), paths[i]) == 0);
        char* out = na_build_xml((na_endpoint_t)i, &input);
        CHECK(out != NULL && strcmp(out, gold[i]) == 0);
        free(out);
    }
    CHECK(na_endpoint_path((na_endpoint_t)99) == NULL);
    CHECK(na_build_xml((na_endpoint_t)99, &input) == NULL);

    char* node = na_xml_tag(gold[0], "host-name");
    CHECK(node != NULL && strcmp(node, input.host_name) == 0);
    free(node);
    node = na_xml_tag(gold[3], "excheck-args");
    CHECK(node != NULL && strcmp(node, input.excheck_args) == 0);
    free(node);
    CHECK(na_xml_tag(gold[0], "host") == NULL);
    node = na_xml_tag("<r><!-- <x>fake</x> --><x>real</x></r>", "x");
    CHECK(node != NULL && strcmp(node, "real") == 0);
    free(node);
    node = na_xml_tag("<r><x a='>' /></r>", "x");
    CHECK(node != NULL && node[0] == '\0');
    free(node);
    node = na_xml_tag("<r><x>&#x6c34;<![CDATA[<&]]></x></r>", "x");
    CHECK(node != NULL && strcmp(node, "\xe6\xb0\xb4<&") == 0);
    free(node);
    CHECK(na_xml_tag("<x>&unknown;</x>", "x") == NULL);
    CHECK(na_xml_tag("<x><y></x>", "x") == NULL);
    /* A repeated field would make the value ambiguous. */
    CHECK(na_xml_tag("<r><ticket>a</ticket><ticket>b</ticket></r>", "ticket") == NULL);
    CHECK(na_xml_tag("<r><keep-url>/k</keep-url></r><keep-url>/j</keep-url>", "keep-url") == NULL);
    CHECK(na_xml_tag("<r><tickets>a</tickets></r>", "ticket") == NULL);
}

static void xml_envelope(void)
{
    CHECK(na_xml_tag("<response><ticket>a</ticket>", "ticket") == NULL);
    CHECK(na_xml_tag("<response><ticket>a</ticket></response>garbage", "ticket") == NULL);
    CHECK(na_xml_tag("<response><ticket>a</ticket></response><response><expire>3</expire></response>",
                     "ticket") == NULL);
    CHECK(na_xml_tag("</first><response><ticket>a</ticket></response>", "ticket") == NULL);
    CHECK(na_xml_tag("<response><ticket>a</ticket><other>&bad;</other></response>", "ticket") == NULL);
    CHECK(na_xml_tag("<response><ticket>a</ticket><x></response>", "ticket") == NULL);
}

static void xml_fields(void)
{
    CHECK(na_xml_tag("<response><term-url>/t<x/></term-url></response>", "term-url") == NULL);
    char* value = na_xml_tag("<response><excheck-args><x/></excheck-args></response>", "excheck-args");
    CHECK(value != NULL && strcmp(value, "<x/>") == 0);
    free(value);
    value = na_xml_tag("<response><ticket>real</ticket><!-- <ticket>fake</ticket> -->"
                       "<other><![CDATA[<ticket>fake</ticket>]]></other></response>", "ticket");
    CHECK(value != NULL && strcmp(value, "real") == 0);
    free(value);
    CHECK(na_xml_tag("<response><ticket>first</ticket><ticket/></response>", "ticket") == NULL);
}

static void xml_attributes(void)
{
    static const char* const bad[] = {
        "<r flag><x/></r>", "<r a=bare><x/></r>", "<r a='x'a='y'><x/></r>",
        "<r a='x' a=\"y\"><x/></r>", "<r a='<'><x/></r>", "<r a='&unknown;'><x/></r>"
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i) CHECK(na_xml_tag(bad[i], "x") == NULL);
    char* value = na_xml_tag("<r a='&lt;' b = \"ok\"><x/></r>", "x");
    CHECK(value != NULL && *value == '\0');
    free(value);
}

static void xml_characters(void)
{
    static const char* const bad[] = {"\xef\xbf\xbe", "\xef\xbf\xbf", "\x01", "\xc0\xaf", "\xed\xa0\x80"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i) {
        char text[120];
        na_values_t fields = {.passwd = bad[i]};
        CHECK(na_build_xml(NA_EP_AUTH, &fields) == NULL);
        snprintf(text, sizeof(text), "<x>%s</x>", bad[i]);
        CHECK(na_xml_tag(text, "x") == NULL);
        snprintf(text, sizeof(text), "<x><![CDATA[%s]]></x>", bad[i]);
        CHECK(na_xml_tag(text, "x") == NULL);
        fields.excheck_args = text;
        CHECK(na_build_xml(NA_EP_KEEP, &fields) == NULL);
    }
    CHECK(na_xml_tag("<x>&#0;</x>", "x") == NULL);
    CHECK(na_xml_tag("<x>&#xFFFE;</x>", "x") == NULL);
    CHECK(na_build_xml(NA_EP_KEEP, &(na_values_t){.excheck_args = "</excheck-args><ticket>fake</ticket>"}) == NULL);
}

static void xml_encoding(void)
{
    static const struct { const char* xml; const char* tag; const char* expected; } accepted[] = {
        {"<?xml version=\"1.0\" encoding=\"GBK\"?><response><ticket>abc123</ticket></response>", "ticket", "abc123"},
        {"<?xml version=\"1.0\" encoding=\"GB2312\"?><response><ticket>xyz</ticket></response>", "ticket", "xyz"},
        {"<?xml version=\"1.0\" encoding=\"ISO-8859-1\" standalone=\"yes\"?><response><ticket>ok</ticket></response>", "ticket", "ok"},
        {"<?xml version=\"1.0\" encoding=\"GBK\"?><response><msg>&#x6c34;</msg></response>", "msg", "\xe6\xb0\xb4"},
        {"<?xml version=\"1.0\" encoding=\"UTF-8\"?><response><msg>\xe4\xb8\xad\xe6\x96\x87</msg></response>", "msg", "\xe4\xb8\xad\xe6\x96\x87"}
    };
    for (size_t i = 0; i < sizeof(accepted) / sizeof(*accepted); ++i) {
        char* value = na_xml_tag(accepted[i].xml, accepted[i].tag);
        CHECK(value != NULL && strcmp(value, accepted[i].expected) == 0);
        free(value);
    }

    static const char* const rejected[] = {
        "<?xml version=\"1.0\" encoding=\"GBK\"?><response><msg>\xe4\xb8\xad\xe6\x96\x87</msg></response>",
        "<?xml version=\"1.0\" encoding=\"GBK\"?><response><msg>\xd6\xd0\xce\xc4</msg></response>",
        "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><response><msg>\xc3\xa9</msg></response>",
        "\xef\xbb\xbf<?xml version=\"1.0\" encoding=\"GBK\"?><response><ticket>abc</ticket></response>",
        "<?xml version=\"1.0\" encoding=\"\"?><response><ticket>abc</ticket></response>",
        "<?xml version=\"1.0\" encoding=\"GB K\"?><response><ticket>abc</ticket></response>"
    };
    for (size_t i = 0; i < sizeof(rejected) / sizeof(*rejected); ++i) {
        CHECK(na_xml_tag(rejected[i], "msg") == NULL);
        CHECK(na_xml_tag(rejected[i], "ticket") == NULL);
    }
}

static void error_code(void)
{
    const char* const bad[] = {"", " \t", "-0", "+14", "0abc", "12 3", "2147483648",
                               "0000000000000000", "9999999999999999999999"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i) {
        CHECK(na_error_code_parse(bad[i], strlen(bad[i])) == NA_CODE_MISSING);
    }
    CHECK(na_error_code_parse(NULL, 0) == NA_CODE_MISSING);
    CHECK(na_error_code_parse(" \t0014 \t", 8) == 14);
    CHECK(na_error_code_parse("0\0", 2) == NA_CODE_MISSING);
    CHECK(na_error_code_parse("2147483647", 10) == 2147483647);
}

static void classify(void)
{
    CHECK(na_classify(1, 200, 0, true) == NA_OK);
    CHECK(na_classify(1, 200, 300, true) == NA_OK);
    CHECK(na_classify(1, 200, 14, true) == NA_SESSION_INVALID);
    CHECK(na_classify(1, 200, NA_AUTH_TRANSIENT, true) == NA_RETRYABLE);
    CHECK(na_classify(1, 200, 99, true) == NA_UNKNOWN);
    CHECK(na_classify(1, 200, 14, false) == NA_UNKNOWN);
    CHECK(na_classify(1, 200, NA_CODE_MISSING, false) == NA_UNKNOWN);
    CHECK(na_classify(0, 200, 0, true) == NA_RETRYABLE);
    CHECK(na_classify(1, 502, 0, true) == NA_RETRYABLE);
    CHECK(na_term_confirmed(0) && na_term_confirmed(14));
    CHECK(!na_term_confirmed(300) && !na_term_confirmed(NA_CODE_MISSING));
}

static void policy(void)
{
    struct na_facts facts = {.enabled = true, .online = true, .now_ms = 1000,
        .state_generation = 1, .previous_state_generation = 1, .session_generation = 1,
        .state_observation = 2, .previous_state_observation = 1,
        .state_code = 14, .previous_state_code = 14, .heartbeat_due = true};
    CHECK(na_policy_decide(&facts) == NA_ACTION_HEARTBEAT);
    facts.heartbeat_due = false;
    CHECK(na_policy_decide(&facts) == NA_ACTION_REAUTH);
    facts.previous_state_observation = 2;
    CHECK(na_policy_decide(&facts) == NA_ACTION_WAIT);
    facts.previous_state_observation = 1;
    facts.previous_state_generation = 2;
    CHECK(na_policy_decide(&facts) == NA_ACTION_WAIT);
    facts.previous_state_generation = 1;
    facts.previous_state_code = 300;
    CHECK(na_policy_decide(&facts) == NA_ACTION_WAIT);
    facts.previous_state_code = 14;
    facts.state_code = 99;
    CHECK(na_policy_decide(&facts) == NA_ACTION_WAIT);
    facts.state_code = 14;
    facts.reauth_after_ms = 1001;
    CHECK(na_policy_decide(&facts) == NA_ACTION_WAIT);
    facts.reauth_after_ms = 1000;
    facts.cooldown_until_ms = 1001;
    CHECK(na_policy_decide(&facts) == NA_ACTION_WAIT);
    facts.now_ms = 1001;
    CHECK(na_policy_decide(&facts) == NA_ACTION_REAUTH);
    facts.reauth_exhausted = true;
    CHECK(na_policy_decide(&facts) == NA_ACTION_WAIT);
    facts.logout_requested = true;
    CHECK(na_policy_decide(&facts) == NA_ACTION_LOGOUT);
    facts.online = false;
    facts.login_due = true;
    CHECK(na_policy_decide(&facts) == NA_ACTION_WAIT);
    facts.logout_requested = false;
    facts.reauth_exhausted = false;
    CHECK(na_policy_decide(&facts) == NA_ACTION_LOGIN);
    facts.enabled = false;
    CHECK(na_policy_decide(&facts) == NA_ACTION_WAIT);
    CHECK(na_auth_retry_delay_ms(0) == 5000 && na_auth_retry_delay_ms(1) == 15000 &&
          na_auth_retry_delay_ms(2) == 30000 && na_auth_retry_delay_ms(3) == 60000 &&
          na_auth_retry_delay_ms(4) == 0);
}

int main(int argc, char** argv)
{
    CHECK(argc == 2);
    if (!strcmp(argv[1], "local_time")) local_time();
    else if (!strcmp(argv[1], "xml")) { xml(); dynamic_xml(); }
    else if (!strcmp(argv[1], "xml_envelope")) { xml_envelope(); dynamic_modules(); }
    else if (!strcmp(argv[1], "xml_fields")) xml_fields();
    else if (!strcmp(argv[1], "xml_attributes")) xml_attributes();
    else if (!strcmp(argv[1], "xml_characters")) xml_characters();
    else if (!strcmp(argv[1], "xml_encoding")) xml_encoding();
    else if (!strcmp(argv[1], "error_code")) error_code();
    else if (!strcmp(argv[1], "classify")) classify();
    else if (!strcmp(argv[1], "policy")) policy();
    else if (!strcmp(argv[1], "platform_uses_dynamic")) platform_uses_dynamic();
    else CHECK(0);
    return EXIT_SUCCESS;
}
