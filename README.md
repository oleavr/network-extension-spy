### How to build and run

```sh
$ git clone https://github.com/oleavr/network-extension-spy.git
$ cd network-extension-spy/
$ npm install
$ node dist/bin/network-extension-spy.js -U -f com.example.android
```

### Development workflow

To continuously recompile on change, keep this running in a terminal:

```sh
$ npm run app:watch
```

Plus another terminal with:

```sh
$ npm run agent:watch
```

And use an editor like Visual Studio Code for code completion and instant
type-checking feedback.