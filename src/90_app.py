# ----------------------------------------------------------------- application
APP_ID = "io.github.example.Excubitor"


class App(Adw.Application):
    def __init__(self, fake):
        super().__init__(application_id=APP_ID)
        self.fake = fake
        quit_ = Gio.SimpleAction.new("quit", None)
        quit_.connect("activate", lambda *_: self.quit())
        self.add_action(quit_)
        self.set_accels_for_action("app.quit", ["<Ctrl>q"])

    def do_activate(self):
        win = self.props.active_window
        if not win:
            backend = FakeBackend() if self.fake else PsutilBackend()
            win = MainWindow(self, backend, 1000 if self.fake else 2000)
        win.present()


def install_cli(on):
    """Same as the menu's Add to Applications Menu. Returns an error message, or None."""
    p = _paths(APP_ID)
    if not on and not (os.path.exists(p["desktop"]) or os.path.isdir(p["dir"])):
        print("Not installed")
        return None
    try:
        (install_app if on else uninstall_app)(APP_ID)
    except OSError as e:
        return "could not %s: %s" % ("install" if on else "uninstall", e)
    if on:
        print("Installed to %s\nMenu entry: %s\nLauncher: %s" % (p["dir"], p["desktop"], p["bin"]))
        if not trusted_helper():
            print("For UDP rates and other users' processes: sudo python3 %s --install"
                  % os.path.join(p["dir"], "excubitor-helper.py"))
    else:
        print("Removed %s, %s and %s" % (p["dir"], p["desktop"], p["bin"]))
        if trusted_helper():
            print("The root helper is still installed: sudo python3 %s --uninstall" % trusted_helper())


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--fake", action="store_true", help="use generated data")
    menu = ap.add_mutually_exclusive_group()
    menu.add_argument("--install", action="store_true", help="add to the applications menu")
    menu.add_argument("--uninstall", action="store_true", help="remove from the applications menu")
    args = ap.parse_args()
    if args.install or args.uninstall:
        sys.exit(install_cli(args.install))
    if not args.fake and psutil is None:
        sys.exit("psutil is missing: pip install psutil (or run with --fake)")
    sys.exit(App(args.fake).run([sys.argv[0]]))
