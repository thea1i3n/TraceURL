# TraceURL

TraceURL is an educational URL inspection app. Paste a link to see the address characteristics detected by its analyzer before deciding whether to open it. The frontend does not open submitted URLs.

## Stack

- Frontend: vanilla HTML, CSS, and JavaScript served as static files; no frontend framework or build step.
- Backend: Node.js with Express, MongoDB through Mongoose, and Node's built-in test runner.

## Local setup

1. Install Node.js and make a MongoDB database available.
2. Copy `backend/.env.example` to `backend/.env` and replace the placeholder `MONGODB_URI` with your own connection string. Keep this file private.
3. In `backend/`, install dependencies and start the API:

   ```sh
   npm install
   npm run dev
   ```

   The backend listens on port `5000` by default and allows the frontend origin `http://localhost:5500` by default.
4. Serve the static frontend from `frontend/` on port `5500`, for example:

   ```sh
   cd frontend
   python3 -m http.server 5500
   ```

5. Open `http://localhost:5500` in a browser. The default `frontend/config.js` points to `http://localhost:5000`.

For a production deployment, set `apiBaseUrl` in `frontend/config.js` to the public backend origin before serving the frontend (for example, `https://api.example.com`). This is a public browser setting; do not put MongoDB credentials or other backend secrets in frontend files.

## Tests and checks

Run the backend test suite from `backend/`:

```sh
npm test
```

Check frontend JavaScript syntax from the project root:

```sh
node --check frontend/app.js
```

## Current feature limitations

- The scanner reports URL structure and characteristics such as protocol, hostname, encoded characters, sign-in related text, port, and path details.
- It does not check threat intelligence feeds or known malicious-site lists.
- It does not determine or guarantee that a URL is safe.
- The implemented scan API accepts URL submissions; this project does not currently provide user accounts or a scan history interface.
