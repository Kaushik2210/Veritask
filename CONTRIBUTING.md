# Contributing

Thanks for helping out. For anything bigger than a small fix, please open an issue first so we can agree on the approach.

## Setup

Python 3.11+ (CI uses 3.12) and Node 22.

```sh
pip install -e .[dev]
```

## Before you open a pull request

```sh
ruff check src tests bench site
pytest -q
python -m bench.run
```

If you change `dashboard/`, run `npm ci`, `npm run lint` and `npm run build` there. For `web/`, run `npm ci`, `npm run typecheck` and `npm run build`.

## Pull requests

- Keep each pull request to one change.
- Add or update tests when behaviour changes.
- Say what you changed, why, and how you checked it.

Contributions are accepted under the project's [license](LICENSE).
