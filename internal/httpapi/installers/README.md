The release packager places one Windows setup program here in its private
build snapshot. Its filename is the SHA-256 of the agent it contains. The
server embeds this directory and offers setup only for that exact agent in
the running release. Ordinary source builds have no installer. Never commit
binaries to this directory.
