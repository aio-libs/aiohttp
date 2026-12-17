Fixed the Python HTTP parser accepting request targets that the C parser
rejects, such as raw non-ASCII bytes, invalid characters in the authority
component, or a fragment directly after the authority -- by
:user:`vinod-codes`.
