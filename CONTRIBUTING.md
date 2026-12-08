# Contributing

Issues and pull requests are welcome, especially short examples of a missed vulnerability or of a false alarm.

```bash
npm install
npm test
```

- Every rule change needs a dangerous example and its safe twin in `test/scan.test.js`.
- The tool must never run the scanned code.
