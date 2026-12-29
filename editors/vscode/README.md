# Nomancry Language for Visual Studio Code

Open a `.nc` file for syntax highlighting, bracket matching and the `urmain`, `urfn` and `urcontract` snippets.

## Enable language features

Install the [Nomancry compiler](https://nomancry-inprod.github.io/nomancry/download) and make sure `nc --version` works in your terminal. Alternatively, set **Nomancry â€º Executable Path** to the absolute path of `nc` or `nc.exe`.

In a trusted workspace the extension starts `nc lsp` over standard input and output. Use the Problems panel for diagnostics, hover over a declaration, press F12 to find a definition, or run **Format Document**. The language server checks individual open files. Use **Nomancry: Check Current File** for imports and project policy checks.

## Commands

- **Nomancry: Check Current File** saves the active file and runs `nc check` as a VS Code task.
- **Nomancry: Audit Current File** saves the file and runs `nc audit` in the task terminal.
- **Nomancry: Restart Language Server** reloads the compiler after installation.

Disable **Nomancry â€º Language Server: Enabled** for syntax and snippets only. The extension does not install a compiler.

## First program

```nc
mod hello

pub fn main() uses [IO] {
    print("Hello, Nomancry!")
}
```

[Language guide](https://nomancry-inprod.github.io/nomancry/language) Â· [Playground](https://nomancry-inprod.github.io/nomancry/playground) Â· [Report issues](https://github.com/nomancry-inprod/nomancry/issues)
