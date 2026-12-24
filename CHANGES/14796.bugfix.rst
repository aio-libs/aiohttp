Fixed the Python HTTP parser accepting invalid chunk extensions (such as
control characters, unterminated quoted strings, or a trailing ``;``) that
the C parser rejects, by validating chunk extensions against the same
grammar -- by :user:`vinod-codes`.
