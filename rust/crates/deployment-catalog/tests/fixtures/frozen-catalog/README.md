# Frozen CLI catalog fixture

These ten JSON files reproduce the historical catalog input for the 34
frozen CLI cases in `contracts/deployment-catalog-cli-behavior.json`. Each
file matches its corresponding Git blob in application commit
`c31f35aa3cef6c3665d3bc22576520fa8aeca6d3`. The original result corpus is
preserved alongside the current CLI expectations. The metadata includes
secret field names and descriptors for the CLI selectors.

`referenced-paths.txt` lists the files and directories that those catalog
documents reference, as verified against the same Git tree. The suite
recreates their presence without copying their contents. The catalog
validator checks their existence, and the frozen commands do not read or
execute them.

Use this tree for the frozen CLI regression suite. Product release builds
continue to authenticate and stage their inputs from the selected artifact.
