"""N56/N61 相机用户态配置：原生能力表进入 iOS 15 CMCapture 机型目录。"""
from pathlib import Path

from core.overlay import SourceItem, SourceOverlay
from patches.ios15.impl.rootfs.camera_config import (
    DEST, FILENAMES, SOURCE, build, plan_avgestalt,
)
from patches.ios15.impl.rootfs.dyld_cache import apply_edits


class CameraConfig(SourceOverlay):
    id = "rootfs.camera_config"
    feature = "camera"
    checkpoint_version = "avgestalt-n56-v1"
    after = ("rootfs.n56_model_files",)
    note = "19H422 CMCapture 原生 MultiStream 能力表（保留 A8/H6，不搬 A9/H8）"
    items = (
        SourceItem(source="derive:session", dest=DEST + "/AVCaptureSession.plist",
                   op="copy", depends_on_signing=False, mode=0o644, uid=0, gid=0,
                   check={"plist": True}),
        SourceItem(source="device_s1:" + SOURCE + "/CameraSetup.plist",
                   dest=DEST + "/CameraSetup.plist", op="copy",
                   depends_on_signing=False, mode=0o644, uid=0, gid=0,
                   check={"plist": True}),
    )

    def _model_items(self, ctx):
        model = ctx.t.get("device", {}).get("model", "n56ap").removesuffix("ap").upper()
        if model == "N56":
            return self.items
        src = f"System/Library/Frameworks/MediaToolbox.framework/{model}"
        dst = f"System/Library/PrivateFrameworks/CMCapture.framework/{model}"
        return (
            SourceItem(source="derive:session", dest=dst + "/AVCaptureSession.plist",
                       op="copy", depends_on_signing=False, mode=0o644, uid=0, gid=0,
                       check={"plist": True}),
            SourceItem(source="device_s1:" + src + "/CameraSetup.plist",
                       dest=dst + "/CameraSetup.plist", op="copy",
                       depends_on_signing=False, mode=0o644, uid=0, gid=0,
                       check={"plist": True}),
        )

    def derive(self, ctx, name, item):
        if name != "session":
            raise ValueError(f"未知相机派生项: {name}")
        model = ctx.t.get("device", {}).get("model", "n56ap").removesuffix("ap").upper()
        src = f"System/Library/Frameworks/MediaToolbox.framework/{model}"
        if ctx.donor_dir:
            ctx.verify_device_system(None)
            root = Path(ctx.donor_dir)
            raw = {n: (root / src / n).read_bytes() for n in FILENAMES}
            provenance = {"donor_dir": str(root), "model": model, "build": "16H88",
                          "source_paths": [src + "/" + n for n in FILENAMES]}
        else:
            session = ctx.ssh
            ctx.verify_device_system(session)
            session.mount(ctx.t["mounts"]["system12"], "/mnt1", ro=True)
            raw = {n: session.sh(f'cat "/mnt1/{src}/{n}"') for n in FILENAMES}
            provenance = {"source": f"verified {model} SystemA", "model": model, "build": "16H88",
                          "source_paths": [src + "/" + n for n in FILENAMES]}
        output = Path(ctx.wk("camera-config"))
        report = build(raw[FILENAMES[0]], raw[FILENAMES[1]], output, provenance=provenance, model=model)
        ctx.patch_reports[self.id] = report
        return str(output / FILENAMES[0])

    def signing_inputs(self, ctx):
        model = ctx.t.get("device", {}).get("model", "n56ap").removesuffix("ap").upper()
        return {"cache_plans": (plan_avgestalt(ctx.mount_rootfs("j96"), model=model),)}

    def apply(self, ctx, art=None):
        model = ctx.t.get("device", {}).get("model", "n56ap").removesuffix("ap").upper()
        plan = plan_avgestalt(ctx.mount_rootfs("j96"), model=model)
        orig_items = self.items
        try:
            self.items = self._model_items(ctx)
            super().apply(ctx, art)
        finally:
            self.items = orig_items
        result = apply_edits(ctx.ssh, self.mount, plan)
        ctx.ssh.sync()
        ctx.patch_reports[self.id].update(
            cache_plan=plan,
            cache_result=result,
            trustcache_entries=result["trustcache_entries"],
        )
