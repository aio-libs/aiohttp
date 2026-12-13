Fixed ``BytesPayload`` mishandling typed and multidimensional memoryviews:
``write_with_length()`` truncated by elements instead of bytes, ``decode()``
raised ``AttributeError``, and ``as_bytes()`` returned a memoryview instead
of bytes -- by :user:`vinod-codes`.
