Fixed :py:meth:`~aiohttp.BodyPartReader.readline` returning an empty line
before the end of a part whose content ends with a newline, without setting
:py:meth:`~aiohttp.BodyPartReader.at_eof`. Moving on to the next part then
raised ``ValueError`` or a header parsing error, so reading a text upload
line by line failed for most files
-- by :user:`Pranavv-dev`.
