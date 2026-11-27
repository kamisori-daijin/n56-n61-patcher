from core.overlay import SourceItem, SourceOverlay


PATHS = (
    "System/Library/LaunchDaemons/com.apple.jetsamproperties.N61.plist",
    "usr/share/firmware/multitouch/N61.mtprops",
    "Library/Audio/Tunings/N61",
    "System/Library/Frameworks/MediaToolbox.framework/N61",
    "System/Library/PrivateFrameworks/ACTFramework.framework/N61",
)


class RootfsN61ModelFiles(SourceOverlay):
    id = "rootfs.n56_model_files"
    feature = "model_n61"
    scope = "device"
    checkpoint_version = 2
    note = "从本机 SystemA 补 N61 机型文件"
    items = tuple(SourceItem(source="device_s1:" + path, dest=path,
                             op="copy-if-missing", depends_on_signing=False)
                  for path in PATHS) + (
        SourceItem(source="device_s1:System/Library/ProductDocuments/RegulatoryImages",
                   dest="System/Library/ProductDocuments/RegulatoryImages",
                   op="copy", depends_on_signing=False),
        SourceItem(source="device_s1:System/Library/Watchdog/ThermalMonitor.bundle/N61AP.bundle/Info.plist",
                   dest="System/Library/ThermalMonitor/N61AP-Info.plist",
                   op="copy-if-missing", depends_on_signing=False,
                   mode=0o644, uid=0, gid=0, check={"plist": True}),
    )

    def apply(self, ctx, art=None):
        super().apply(ctx, art)
        from patches.shared.impl.rootfs.regulatory_model import reader

        session = ctx.ssh
        helper = self.mount + "/.n61-regulatory-model"
        session.deploy_path(reader(ctx), helper, uid=0, gid=0)
        session.sh(f'chmod 755 "{helper}"')
        try:
            model = session.sh(f'"{helper}"').decode().strip()
        finally:
            session.sh(f'rm -f "{helper}"')
        variant = {"A1549": "A", "A1586": "B", "A1589": "B"}.get(model, "A")
        if variant == "B":
            images = self.mount + "/System/Library/ProductDocuments/RegulatoryImages/"
            suffix = "_3only_@2x~iphone.png"
            session.sh(f'cp -p "{images}RegulatoryInfo-N61AP-B{suffix}" '
                       f'"{images}RegulatoryInfo-N61AP-A{suffix}" || true')
        ctx.patch_reports[self.id] = {"regulatory_model": model, "regulatory_image_variant": variant}
        session.sync()
