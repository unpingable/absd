# Frozen SSH helper: optional native C manual successor

The integration steward assigned this exact pin correction on 2026-11-08
at 03:53 UTC after merge7 composed #28 and #197. The native C packaging
commit `2f18c29e55aa09f65b7d54639871b561cefc1576` changes the manual-file
selection helper in `scripts/ssh_absd.py`; its previous whole-file pin is stale.
This pin-only correction needs steward review and integration, and does not
change the SSH helper itself or revise historical qualification verdicts.

## Exact identities

- Previous Git blob: `7f3f6a084468c92e34df008a9678db8bd8ba7821`.
- Successor Git blob: `3e360b69ce2a888245eff518a4cab8fa44133ed2`.
- Successor content SHA256: `723ab36bb6ed59d7a486c4004c82f8073b8bc1398e04abe132e2525b3d81a964`.
- SHA256 of `git diff OLD_BLOB NEW_BLOB`: `a866568db2570863db3e28a1f32e8098ad7a4e6b33ccc8477b096f3cc007a317`.

The entire delta is confined to `manual(root)`, now
`manual(root, *, native_c=False)`. The former list comprehension becomes a
loop over the same sorted rendered-manual paths. It still skips directories
and returns `(image_path, bytes)` pairs. With the default `native_c=False`,
it omits `cat1/cc.0` and removes lines beginning `cc(1) - ` from `whatis`.
With `native_c=True`, it includes all pages and the unfiltered index. The
docstring now describes explicit optional-command selection. No other helper,
SSH/session behavior, storage-fence path or matrix assertion changes.

## Disposition and verification

Advance only this exact whole-file blob in `REVIEWED_BLOBS` and the independent
control inventory `REVIEWED`. Every other pin, historical fixture and mutation
control remains unchanged. No wildcard or broader diff allowance is added.
This restores the source-boundary check for the reviewed packaging successor;
it does not constitute runtime or distribution acceptance.

The real checker before correction refuses the new blob. After correction:

```sh
python3 -B -I scripts/check-storage-fence-frozen.py
python3 -B -I scripts/test_storage_fence_frozen.py
```

Preserve the original failure and the exact delta beside the successor test
results in the existing Astra lane's `merge7-gate-fixes` evidence directory.
