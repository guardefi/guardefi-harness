# ISL parser

`isl-parser.cjs` bundles the recursive-descent parser from WholeStack Core,
commit `39a38218209ce1df5652cc9259c040e4d87f609f`, package
`@isl-lang/parser` version 1.0.0. The upstream package lists the ISL Team as
author and MIT as its license. The bundle exposes only `parse`. Guardefi
validates its restricted EVM profile before invoking this parser and checks
the resulting AST before generating Solidity.

Rebuild from that upstream checkout with esbuild 0.25.12:

```sh
echo 'export {parse} from "./packages/isl/parser/src/parser.ts"' |
  esbuild --bundle --platform=node --format=cjs --target=node22 \
    --sourcefile=guardefi-isl-entry.ts --outfile=isl-parser.cjs
```

## MIT License

Copyright ISL Team

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
