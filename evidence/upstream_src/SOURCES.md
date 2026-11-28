# Upstream source pinning — boxlite host-path handling

Purpose: establish, from upstream code rather than the local stand-in, that
`SimpleBox.copy_in` / `copy_out` / `volumes` accept host filesystem paths
verbatim and perform host-side reads/writes with no confinement.

Retrieved 2026-11-27T22:35Z from `https://github.com/boxlite-ai/boxlite`.

| Version | Tag commit | Raw base |
|---|---|---|
| v0.15.0 (PyPI current) | `06bd5da62f6a9687734577a05964dffac7398ae6` | `https://raw.githubusercontent.com/boxlite-ai/boxlite/v0.15.0/` |
| v0.5.10 (server's declared minimum) | `348eef19c6b16b7f38d87716fc5159cd86423173` | `https://raw.githubusercontent.com/boxlite-ai/boxlite/v0.5.10/` |

## File hashes (sha256)

```
013b638a112a27018decbfa778696fd40d0a8686297ce03cafdbe6a8abe1faa0  v0.15.0/box_handle.rs
ecbae61808235f4b185889072fa549969b73372cfa37588fecd6eeb755d8e2f1  v0.15.0/box_impl.rs
5716c7ebe17a8b9774ddf70532439d3e1d982741eb132501ac5146bf8beb9bd9  v0.15.0/options.rs
7cf2eb3e91d29a5a9a0d4cbd38f68e041b63aff0e1e0297bf525b18796fc5621  v0.15.0/runtime_options.rs
54ca72b7e4294e56599d7f34ba5dbd68094d9c4476f9c6461d653e1c3cbaa72a  v0.15.0/simplebox.py
4250692e97f8394b3858fc236536c06737dedbbd78c9b2807e0323271977376e  v0.15.0/tar.rs
5249000770e1ddc8a940db0110681dc8dd2930a3a3a81150e689c0aeef058193  v0.5.10/box_handle.rs
f6bcbe6d2e791983de445ec920cdbc28aa095869602d209602be739545092d4c  v0.5.10/box_impl.rs
eaad3804e65ec890d82e2cc8cb9ae610eafae3fc3908421c47a33bc2400ea332  v0.5.10/simplebox.py
```

## Data-flow citations

### Python layer — no validation

v0.15.0 `sdks/python/boxlite/simplebox.py`:

- `:489` `async def copy_in(self, host_path: str, container_dest: str, ...)`
- `:555` `await self._box.copy_in(host_path, container_dest, opts)`
- `:557` `async def copy_out(self, container_src: str, host_dest: str, ...)`
- `:612` `await self._box.copy_out(container_src, host_dest, opts)`

v0.5.10 `sdks/python/boxlite/simplebox.py`: `:295`, `:353`, `:355`, `:397`.
No `realpath`, `commonpath`, allow-list, or `..` check in either version.

### PyO3 binding — raw string to `Path`

v0.15.0 `sdks/python/src/box_handle.rs`:

- `:230` `fn copy_in<'a>(..., host_path: String, ...)`
- `:243` `.copy_into(std::path::Path::new(&host_path), &container_dest, opts)`
- `:252` `fn copy_out<'a>(..., host_dest: String, ...)`
- `:265` `.copy_out(&container_src, std::path::Path::new(&host_dest), opts)`

v0.5.10 `sdks/python/src/box_handle.rs`: `:108`, `:121`, `:130`, `:143`.

### Native copy — host read/write

v0.15.0 `src/boxlite/src/litebox/box_impl.rs`:

- `:1028` `copy_into(host_src: &Path, container_dst: &str, ...)`
- `:1058` `pack_stream(host_src.to_path_buf(), PackContext { ... })`
- `:1097` `copy_out(container_src: &str, host_dst: &Path, ...)`
- `:1129` `unpack_stream(stream, host_dst.to_path_buf(), UnpackContext { mkdir_parents: true, ... })`

v0.15.0 `src/shared/src/tar.rs`:

- `:172` `pub async fn pack_stream(src: PathBuf, opts: PackContext)`
- `:173` only check is `if !src.exists()` — then the whole path is packed
- `:277` `unpack_blocking(tar_path, dest, ...)` extracts to the caller's `dest`

v0.5.10 `boxlite/src/litebox/box_impl.rs`:

- `:387` `copy_into`; `:436` `copy_out`
- `:576` `build_tar_from_host`; `:613` `append_path_with_name(&src, name)` reads the host path
- `:623` `extract_tar_to_host`; `:641` `archive.unpack(dest)` writes the host path

### Volumes — raw host path into `VolumeSpec`

v0.15.0 `sdks/python/src/options.rs`:

- `:855` `struct PyVolumeSpec`; `:857` `host_path: String`
- `:866` `VolumeSpec::bind_mount(v.host_path, v.guest_path)`

v0.15.0 `src/boxlite/src/runtime/options.rs`:

- `:1048` `pub struct VolumeSpec`; `:1060` `pub host_path: String`
- `:1071` `pub fn bind_mount(host_path, guest_path)` stores `host_path: host_path.into()`

## Conclusion

Both the declared minimum (0.5.10) and current (0.15.0) SDKs forward
model-controlled `host_path` / `host_dest` / `host_path` (volumes) to host
filesystem operations without canonicalisation, allow-listing, or staging-root
confinement. The local stand-in used by the PoC reproduces these semantics; the
authoritative behaviour is in the pinned upstream files above.

## Audited `boxlite-mcp` server (added 2026-11-28)

`boxlite-mcp-server-9256a29/` vendors the exact audited target files so the
package is self-contained (no clone needed to inspect the vulnerable code):

| File | sha256 |
|---|---|
| `server.py` | `9fe9af5667082eac72dea70545d261401c6168ed26529fa2739ee2644750a899` |
| `pyproject.toml` | `7cd3d093dffd10a3a422eb8d3b432cdfb000e33c48829043e1c7646de12e5f0c` |
| `COMMIT.txt` | commit `9256a296e14bb7e4700454bec3fabba11670e203` (2026-02-09), repo `github.com/boxlite-ai/boxlite-mcp` |

`server.py` is byte-identical in PyPI 0.2.5 and 0.3.0 (latest at audit time).
