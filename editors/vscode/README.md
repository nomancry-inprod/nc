# Nomancry Language for Visual Studio Code

Open a `.nc` file for syntax highlighting, bracket matching and the `urmain`, `urfn` and `urcontract` snippets.

## Enable language features

Install the [Nomancry compiler](https://nomancry-inprod.github.io/nomancry/download) and make sure `nc --version` works in your terminal. Alternatively, set **Nomancry › Executable Path** to the absolute path of `nc` or `nc.exe`.

In a trusted workspace the extension starts `nc lsp` over standard input and output. Use the Problems panel for diagnostics, hover over a name for its signature and capabilities, press F12 to find a definition or Shift+F12 to find references, or run **Format Document**. These follow `import` into other files. When a name is defined in a module you have not imported, the quick fix **Add 'import ...'** adds it. Type errors are still checked one open file at a time. Use **Nomancry: Check Current File** for imports and project policy checks.

## Commands

- **Nomancry: Check Current File** saves the active file and runs `nc check` as a VS Code task.
- **Nomancry: Audit Current File** saves the file and runs `nc audit` in the task terminal.
- **Nomancry: Restart Language Server** reloads the compiler after installation.

Disable **Nomancry › Language Server: Enabled** for syntax and snippets only. The extension does not install a compiler.

## First program

```nc
mod hello

pub fn main() uses [IO] {
    print("Hello, Nomancry!")
}
```

[Language guide](https://nomancry-inprod.github.io/nomancry/language) · [Playground](https://nomancry-inprod.github.io/nomancry/playground) · [Report issues](https://github.com/nomancry-inprod/nomancry/issues)
