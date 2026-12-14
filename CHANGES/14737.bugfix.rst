Fixed the Python HTTP parser accepting ``Content-Length`` and chunk sizes
larger than the C parser's uint64 maximum, which left connections waiting
for a body that could never arrive, and rejecting a ``Content-Length``
with thousands of digits with an unhandled ``ValueError`` instead of a
400 response -- by :user:`vinod-codes`.
