# Shared by the main health check and the release check.
([("Classify changes", "Pictures and history", "Go / other", "Checks, history and Windows setup",
    "Verify all checks"), "Go / \(range(1; 8))", "E2E / \(range(1; 8))",
    "Console and Edge / \(range(1; 3))", "Windows agent and worker / \(range(1; 3))"] | sort) as $names |
(.jobs | type == "array") and .total_count == ($names | length) and ([.jobs[].name] | sort) == $names and
all(.jobs[]; .run_id == $run and .run_attempt == $attempt and .head_sha == $commit and
    .status == "completed" and
    .conclusion == (if .name == "Pictures and history" then "skipped" else "success" end))
