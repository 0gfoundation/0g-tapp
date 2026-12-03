# app-tls: TLS for an app on tapp. One image, two modes (docs/APP_TLS.md):
#
#   get-app-tls-cert  the app's attested key and certificate into files, then exit — what
#                     the tls-init sidecar did, same flags, for an unmodified nginx or envoy
#   serve             TLS 1.3 in front of the app, with evidence bound to each client
#                     connection at /.well-known/tapp-evidence; the rest goes to the app
#
# Built from a binary already built from this repository rather than compiling again, as
# tls-init is, so the binary in the image is the one that was built and tested.
#
# Debian rather than Alpine: app-tls links against glibc. No ca-certificates: it talks to
# tapp over a Unix socket and to the app over the compose network, never to the internet.
FROM debian:bookworm-slim

COPY app-tls /usr/local/bin/app-tls

# No default subcommand: the compose file states what it wants, and a default here would be
# a second place for that to be decided.
ENTRYPOINT ["/usr/local/bin/app-tls"]
