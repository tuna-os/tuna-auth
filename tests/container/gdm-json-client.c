/* Test-only PAM application that answers GDM's CustomJSON prompt, as
 * gnome-shell does for SSSD's password mechanism or, with "eidp", for its web
 * login. Built by sssd-ad.sh and sssd-ipa.sh.
 *
 *   gdm-json-client SERVICE USER REQUEST_FILE <password
 *   gdm-json-client SERVICE USER REQUEST_FILE eidp
 *
 * With "eidp" it reads no password, and says at once that the user is done at
 * the provider.
 * Writes the JSON it is sent to REQUEST_FILE, unchanged. Calls
 * pam_authenticate only. Exit status: 0 signed in; 1 refused by PAM after a
 * correct JSON conversation; 2 anything else, for example a password prompt
 * outside the JSON protocol. Never prints the password or the reply.
 */
#define _GNU_SOURCE
#include <endian.h>
#include <security/pam_appl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef PAM_BINARY_PROMPT
#define PAM_BINARY_PROMPT 7
#endif

#define EXTENSION "org.gnome.DisplayManager.UserVerifier.CustomJSON"
#define PROTOCOL "auth-mechanisms"
#define REPLY_HEAD "{\"authSelection\":{\"status\":\"Ok\",\"password\":{\"password\":\""
#define REPLY_TAIL "\"}}}"
/* tests/fixtures/sssd/reply_sssd_ipa_eidp.json of tuna-auth-selection */
#define REPLY_EIDP "{\"authSelection\":{\"status\":\"Ok\",\"eidp\":{}}}"

/* GdmPamExtensionJSONProtocol, as in crates/pam_tuna/src/ffi.rs. */
struct gdm_json {
  struct {
    uint32_t length; /* big-endian */
    unsigned char type; /* index in GDM_SUPPORTED_PAM_EXTENSIONS */
  } header;
  char protocol_name[64];
  unsigned int version;
  char *json;
};
_Static_assert(sizeof(struct gdm_json) == 88, "GDM's struct has 88 bytes");
_Static_assert(offsetof(struct gdm_json, protocol_name) == 8, "protocol_name");
_Static_assert(offsetof(struct gdm_json, version) == 72, "version");
_Static_assert(offsetof(struct gdm_json, json) == 80, "json");

static const char *request_file;
static char password[1024];
static int eidp;     /* answer the web login, not the password */
static int requests; /* JSON requests answered */
static int broken;   /* the conversation was not the expected one */

static int fail(const char *why) {
  fprintf(stderr, "gdm-json-client: %s\n", why);
  broken = 1;
  return PAM_CONV_ERR;
}

/* The reply for `eidp` or `password`, malloc'd, or NULL. */
static char *reply_json(void) {
  if (eidp) return strdup(REPLY_EIDP);
  /* An escaped byte takes at most six. */
  char *out = malloc(sizeof REPLY_HEAD + 6 * strlen(password) + sizeof REPLY_TAIL);
  if (!out) return NULL;
  char *p = stpcpy(out, REPLY_HEAD);
  for (const char *s = password; *s; s++) {
    if (*s == '"' || *s == '\\') {
      *p++ = '\\';
      *p++ = *s;
    } else if ((unsigned char)*s < 0x20) {
      p += sprintf(p, "\\u%04x", (unsigned)*s);
    } else {
      *p++ = *s;
    }
  }
  strcpy(p, REPLY_TAIL);
  return out;
}

static int answer(const struct gdm_json *req, struct pam_response *resp) {
  if (requests) return fail("a second JSON request");
  if (!req || be32toh(req->header.length) != sizeof *req) return fail("wrong length of the binary prompt");
  if (req->header.type != 0) return fail("wrong extension type");
  if (strncmp(req->protocol_name, PROTOCOL, sizeof req->protocol_name) != 0) return fail("wrong protocol name");
  if (req->version != 1) return fail("wrong protocol version");
  if (!req->json) return fail("no JSON in the request");

  FILE *f = fopen(request_file, "w");
  if (!f) return fail("cannot open the request file");
  int written = fputs(req->json, f) >= 0;
  if (fclose(f) != 0 || !written) return fail("cannot write the request file");

  /* The module frees both. */
  struct gdm_json *out = calloc(1, sizeof *out);
  char *json = reply_json();
  if (!out || !json) {
    free(out);
    free(json);
    return fail("out of memory");
  }
  out->header.length = htobe32(sizeof *out);
  strcpy(out->protocol_name, PROTOCOL);
  out->version = 1;
  out->json = json;
  resp->resp = (char *)out;
  requests++;
  return PAM_SUCCESS;
}

static int conversation(int n, const struct pam_message **msg, struct pam_response **resp, void *data) {
  (void)data;
  *resp = NULL;
  if (n != 1) return fail("more than one message at once");
  struct pam_response *r = calloc(1, sizeof *r);
  if (!r) return fail("out of memory");
  int rc;
  switch (msg[0]->msg_style) {
    case PAM_BINARY_PROMPT:
      rc = answer((const struct gdm_json *)(const void *)msg[0]->msg, r);
      break;
    case PAM_TEXT_INFO:
    case PAM_ERROR_MSG:
      printf("message: %s\n", msg[0]->msg);
      rc = PAM_SUCCESS;
      break;
    default:
      fprintf(stderr, "prompt: %s\n", msg[0]->msg);
      rc = fail("a prompt outside the JSON protocol");
  }
  if (rc == PAM_SUCCESS) *resp = r;
  else free(r);
  return rc;
}

int main(int argc, char **argv) {
  eidp = argc == 5 && strcmp(argv[4], "eidp") == 0;
  if (argc != 4 && !eidp) {
    fprintf(stderr, "usage: %s SERVICE USER REQUEST_FILE <password\n", argv[0]);
    fprintf(stderr, "       %s SERVICE USER REQUEST_FILE eidp\n", argv[0]);
    return 2;
  }
  request_file = argv[3];
  if (!eidp && !fgets(password, sizeof password, stdin)) return fail("no password on stdin"), 2;
  password[strcspn(password, "\n")] = '\0';
  if (setenv("GDM_SUPPORTED_PAM_EXTENSIONS", EXTENSION, 1) != 0) return 2;

  const struct pam_conv conv = {conversation, NULL};
  pam_handle_t *pamh = NULL;
  int rc = pam_start(argv[1], argv[2], &conv, &pamh);
  if (rc != PAM_SUCCESS) {
    fprintf(stderr, "pam_start: error %d\n", rc);
    return 2;
  }
  rc = pam_authenticate(pamh, 0);
  printf("pam_authenticate: %s\n", pam_strerror(pamh, rc));
  pam_end(pamh, rc);
  explicit_bzero(password, sizeof password);

  if (requests != 1 && !broken) fail("PAM sent no JSON request");
  if (broken) return 2;
  return rc == PAM_SUCCESS ? 0 : 1;
}
