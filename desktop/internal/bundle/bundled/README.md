The static ePtracer builds, embedded in the desktop app so that the app alone
is enough: it runs the one for its own architecture on this computer and pushes
the one for the device's ABI to Android. `desktop/scripts/bundle-android.sh`
copies them here from `dist/`; they are not committed.
