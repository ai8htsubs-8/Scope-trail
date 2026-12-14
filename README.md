# ScopeTrail

ScopeTrail is a lightweight Python-based domain intelligence tool that performs DNS and WHOIS lookups, retrieves domain registration details, and generates downloadable JSON and Markdown reports through a user-friendly web interface.

## Run locally

Use Python 3.11 or newer. Clone the project and open its directory.

```sh
git clone https://github.com/ai8htsubs-8/Scope-trail.git
cd Scope-trail
```

On Windows, run these commands in PowerShell.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -X utf8 web_app.py
```

On macOS or Linux, use the following commands.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -X utf8 web_app.py
```

Open [ScopeTrail](http://localhost:8003) in your browser. Keep the terminal open while using the app. Press Ctrl+C to stop the server. It listens on the local machine only.

## Review a result

1. Enter a hostname without a URL scheme, path, or port. To check the installation locally, use `localhost` with DNS selected.
2. Select DNS, WHOIS, or both. DNS returns an IPv4 address. WHOIS retrieves public registration details for a domain and is skipped for local hostnames and IP addresses.
3. Run the lookup. Each operation has a 15-second timeout in the browser interface. If one fails, you can still review the other result.
4. Download the report as JSON or Markdown. ScopeTrail does not save a lookup history. Your browser saves the downloaded files.

Public lookups require access to the relevant DNS or WHOIS service. Some registries limit the information they return.

## Command line and tests

The CLI entry point is `main.py`. Run `python -X utf8 main.py --help` with the virtual environment active to see its arguments.

Run the HTTP tests from the repository root. They use a temporary local server and simulated lookup responses.

```sh
python -B -X utf8 -m unittest discover -s tests -v
```

## Credits

Original project lead — P V U Divakar. See the [MIT license](LICENSE).
