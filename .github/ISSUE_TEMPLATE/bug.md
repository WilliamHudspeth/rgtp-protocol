name: tests
description: Report test outcomes, lint failures, or a missing test for a behavior change.
labels: ["testing", "bug"]
---

**What broke?**

- [ ] A test is failing that should pass
- [ ] A test is missing for a behavior I just added
- [ ] Ruff reports a lint error

**Reproduction**

```
.venv/bin/pytest -v
```

**Expected**

**Actual**

**Environment** (Python version, OS, commit SHA)
