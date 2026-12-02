# TetherIt

[![Ko-fi](https://img.shields.io/badge/Ko--fi-Buy%20me%20a%20coffee-FF5E5B?logo=ko-fi&logoColor=white)](https://ko-fi.com/ipotato) [![More projects](https://img.shields.io/badge/More%20projects-icedpotat.github.io-24292f?logo=github&logoColor=white)](https://icedpotat.github.io/)

Android USB tethering (RNDIS) on macOS without a kernel extension.

    ./build.sh
    sudo ./tetherit          # or double-click TetherIt.command

1. Plug in the phone and turn on Settings → Network → Hotspot & tethering → USB tethering.
2. TetherIt finds the phone, starts the RNDIS link, creates the `feth7000` interface,
   gets an address by DHCP and sets the route and DNS. While it's running, traffic goes
   through the phone (even when Wi-Fi is on).
3. Press Ctrl+C to stop. The interface and network settings are removed.

If you unplug the phone, TetherIt waits for it and reconnects when you plug it back in.

## Download

Prebuilt universal binaries (Apple Silicon + Intel) are on the [Releases](https://github.com/icedpotat/TetherIt/releases) page. To publish one, push a tag:

```sh
git tag v1.0.0
git push origin v1.0.0
```

## License

[MIT](LICENSE)
