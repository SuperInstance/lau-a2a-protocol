# Changelog

## 0.2.0

- Signatures verify after a save and load, and cover every field except the
  signature. Signatures made by 0.1.0 do not verify with 0.2.0.
- `sign` returns a `Result`; an empty key is refused.
- New `is_expired`.
- Subscribing twice delivers once; search results are ordered by id.
