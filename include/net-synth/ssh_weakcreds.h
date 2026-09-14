/* sotOs · which SSH credentials the persona actually accepts.
 *
 * WHY THIS EXISTS.  The server used to accept the third password attempt
 * whatever it was, and never looked at the credential.  That fails the oldest
 * anti-honeypot check there is: send deliberate garbage and see whether you get
 * in.  Three wrong passwords in a row followed by "welcome" is not something a
 * real box does, and the count was constant, so the pattern read at a glance.
 *
 * Accepting everything on the FIRST attempt fails the same check even faster.
 * What survives it is the thing being imitated: a box whose root password is
 * weak.  It accepts the dictionary hit and rejects the rest -- and the rejection
 * is what makes the eventual success believable.
 *
 * Every attempt is still captured for the debrief before the verdict; rejecting
 * a credential costs no forensics.
 *
 * PER INSTALLATION.  A fixed list is itself a fingerprint once anyone has seen
 * one sotOs: the same passwords open every installation.  This mirrors the
 * persona hostname and the TLS identity -- generate external/sotos_creds.h and
 * define SOTOS_SSH_CREDS_GENERATED to override the committed fallback.
 */
#ifndef SOTNET_SSH_WEAKCREDS_H
#define SOTNET_SSH_WEAKCREDS_H

#ifdef SOTOS_SSH_CREDS_GENERATED
#  include <sotos_creds.h>     /* external/ · per-installation, gitignored */
#else
#  warning "sotOs: building with the COMMITTED weak-credential list. Every installation that does this opens to the same passwords. Run scripts/gen-ssh-creds.sh."
/* A believable weak-root box plus one stale service account.  These are the
 * entries a brute-force list actually carries, so the attacker's own dictionary
 * is what lets them in -- which is the story the box is telling. */
#  define SOTOS_SSH_WEAK_CREDS   \
    { "root",  "123456"   },     \
    { "root",  "password" },     \
    { "root",  "root"     },     \
    { "root",  "toor"     },     \
    { "root",  "admin"    },     \
    { "root",  "hunter2"  },     \
    { "admin", "admin"    },     \
    { "deploy","deploy"   }
#endif

/* OpenSSH's default MaxAuthTries.  Unlimited attempts is its own tell: real
 * sshd drops the connection on the 6th failure. */
#define SOTOS_SSH_MAX_AUTH_TRIES 6

#endif /* SOTNET_SSH_WEAKCREDS_H */
