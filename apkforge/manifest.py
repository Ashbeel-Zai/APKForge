"""Decoded AndroidManifest.xml parsing, patching and permission merging."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from .errors import InputError

ANDROID_NS = "http://schemas.android.com/apk/res/android"
ET.register_namespace("android", ANDROID_NS)

PERMISSION_TAGS = ("uses-permission", "uses-permission-sdk-23")
INTERNET = "android.permission.INTERNET"
RECEIVE_BOOT_COMPLETED = "android.permission.RECEIVE_BOOT_COMPLETED"

# Triggers the boot receiver answers. LOCKED_BOOT_COMPLETED is deliberately
# absent: the loader writes to credential-encrypted storage, which does not
# exist before the first unlock, so starting there would fail silently.
BOOT_ACTIONS = (
    "android.intent.action.BOOT_COMPLETED",
    "android.intent.action.QUICKBOOT_POWERON",
    "android.intent.action.MY_PACKAGE_REPLACED",
)

# Friendly short names for --permissions.
PERMISSION_ALIASES = {
    "internet": "android.permission.INTERNET",
    "camera": "android.permission.CAMERA",
    "read-storage": "android.permission.READ_EXTERNAL_STORAGE",
    "write-storage": "android.permission.WRITE_EXTERNAL_STORAGE",
    "location": "android.permission.ACCESS_FINE_LOCATION",
    "coarse-location": "android.permission.ACCESS_COARSE_LOCATION",
    "fine-location": "android.permission.ACCESS_FINE_LOCATION",
    "mic": "android.permission.RECORD_AUDIO",
    "microphone": "android.permission.RECORD_AUDIO",
    "contacts": "android.permission.READ_CONTACTS",
    "sms": "android.permission.READ_SMS",
    "phone": "android.permission.READ_PHONE_STATE",
}
# Short names that expand to multiple permissions.
PERMISSION_EXPANSIONS = {
    "files": [
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE",
    ],
    "storage": [
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE",
    ],
}

# Injected service that runs the payload in its own process, so a fatal crash
# in the host app's main process (common with games and EGL) leaves the
# session alive. The inline pipeline uses these fixed names; the encrypted
# pipeline passes R8's randomized ones.
PAYLOAD_SERVICE = "com.metasploit.stage.PayloadService"
PAYLOAD_SERVICE_PROCESS = ":msf"


def _android(name: str) -> str:
    return f"{{{ANDROID_NS}}}{name}"


def _android_attr(element: ET.Element, name: str) -> str | None:
    return element.get(f"{{{ANDROID_NS}}}{name}")


def _declared_namespaces(path: Path) -> list[tuple[str, str]]:
    """Read the prefix declarations back out of the file.

    ElementTree consumes `xmlns:*` into its internal namespace map instead of
    keeping them as attributes, so they cannot be read off the parsed tree.
    The only way to learn which prefixes the file used is to watch the parse.
    """
    found: list[tuple[str, str]] = []
    try:
        for _event, data in ET.iterparse(str(path), events=("start-ns",)):
            found.append(data)
    except (ET.ParseError, OSError):
        return []
    return found


def _write_tree(tree: ET.ElementTree, path: Path) -> None:
    """Write the manifest, keeping every prefix the original declared.

    apktool hands back manifests carrying `xmlns:tools`, `xmlns:dist` and
    friends. ElementTree rewrites anything it has not been told about as
    `ns0:`, `ns1:`, which apktool then refuses to rebuild against its
    resource table. Re-registering the declared prefixes keeps the file
    shaped like the one that came in.
    """
    for prefix, uri in _declared_namespaces(path):
        if prefix and prefix not in ("android", "xml"):
            try:
                ET.register_namespace(prefix, uri)
            except ValueError:
                continue
    ET.register_namespace("android", ANDROID_NS)
    tree.write(path, encoding="utf-8", xml_declaration=True)


def parse(path: Path) -> ET.ElementTree:
    try:
        return ET.parse(path)
    except (ET.ParseError, OSError) as exc:
        raise InputError(f"cannot parse manifest {path}: {exc}") from exc


def package_name(root: ET.Element) -> str:
    package = root.get("package")
    if not package:
        raise InputError("manifest has no package attribute")
    return package


def resolve_class(package: str, name: str | None) -> str | None:
    """Resolve relative Android class names ('.MainActivity') to FQNs."""
    if not name:
        return None
    if name.startswith("."):
        return package + name
    if "." not in name:
        return f"{package}.{name}"
    return name


@dataclass(frozen=True)
class Launchable:
    name: str  # resolved target class used to find the smali file
    raw_name: str  # component name as written in the manifest
    kind: str  # "activity" | "activity-alias"
    alias_target: str | None = None
    # Fully-qualified component name, which is what `aapt dump badging`
    # reports for launchable-activity (the alias itself, not its target).
    component_name: str | None = None


def _has_launcher_filter(element: ET.Element) -> bool:
    for intent_filter in element.findall("intent-filter"):
        actions = {
            _android_attr(action, "name")
            for action in intent_filter.findall("action")
        }
        categories = {
            _android_attr(category, "name")
            for category in intent_filter.findall("category")
        }
        if (
            "android.intent.action.MAIN" in actions
            and "android.intent.category.LAUNCHER" in categories
        ):
            return True
    return False


def find_launchables(root: ET.Element) -> list[Launchable]:
    package = package_name(root)
    application = root.find("application")
    if application is None:
        raise InputError("manifest has no <application> element")

    found: list[Launchable] = []
    for element in application.findall("activity"):
        if not _has_launcher_filter(element):
            continue
        raw = _android_attr(element, "name")
        if raw:
            resolved = resolve_class(package, raw) or raw
            found.append(
                Launchable(
                    name=resolved,
                    raw_name=raw,
                    kind="activity",
                    component_name=resolved,
                )
            )

    for element in application.findall("activity-alias"):
        if not _has_launcher_filter(element):
            continue
        raw = _android_attr(element, "name")
        if not raw:
            continue
        target_raw = _android_attr(element, "targetActivity")
        target = resolve_class(package, target_raw)
        component = resolve_class(package, raw) or raw
        found.append(
            Launchable(
                name=target or component,
                raw_name=raw,
                kind="activity-alias",
                alias_target=target,
                component_name=component,
            )
        )
    return found


def _permission_names(root: ET.Element) -> set[str]:
    names: set[str] = set()
    for tag in PERMISSION_TAGS:
        for element in root.findall(tag):
            name = _android_attr(element, "name")
            if name:
                names.add(name)
    return names


def normalize_permission(name: str) -> list[str]:
    key = name.strip()
    lower = key.lower()
    if lower in PERMISSION_EXPANSIONS:
        return list(PERMISSION_EXPANSIONS[lower])
    if lower in PERMISSION_ALIASES:
        return [PERMISSION_ALIASES[lower]]
    if "." in key:
        return [key]
    return [f"android.permission.{key.upper()}"]


def parse_permissions_mode(value: str | None) -> tuple[str, set[str]]:
    """Return (mode, allowset). mode is 'all' or 'allow'."""
    raw = (value or "minimal").strip()
    lower = raw.lower()
    if lower in {"all", "*"}:
        return "all", set()
    if lower in {"minimal", "internet", "none", ""}:
        return "allow", {INTERNET}
    allowed: set[str] = set()
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        for perm in normalize_permission(part):
            allowed.add(perm)
    allowed.add(INTERNET)
    return "allow", allowed


def _insert_permission(root: ET.Element, insert_at: int, name: str) -> int:
    root.insert(insert_at, ET.Element("uses-permission", {_android("name"): name}))
    return insert_at + 1


def merge_permissions(
    target_manifest: Path,
    payload_manifest: Path,
    *,
    permissions: str | None = "all",
) -> list[str]:
    """Add permissions to the target manifest.

    `permissions` controls which payload permissions are merged:
    - "all": copy every permission from the payload manifest (legacy behaviour).
    - "minimal"/"internet"/"none": only ensure INTERNET.
    - comma-separated names/short names: only those, plus INTERNET.

    Returns the list of permission names added.
    """
    mode, allow = parse_permissions_mode(permissions)

    target_tree = parse(target_manifest)
    target_root = target_tree.getroot()
    payload_root = parse(payload_manifest).getroot()

    existing = _permission_names(target_root)
    application = target_root.find("application")
    insert_at = (
        list(target_root).index(application)
        if application is not None
        else len(list(target_root))
    )

    added: list[str] = []
    for tag in PERMISSION_TAGS:
        for element in payload_root.findall(tag):
            name = _android_attr(element, "name")
            if not name or name in existing:
                continue
            if mode != "all" and name not in allow:
                continue
            target_root.insert(insert_at, ET.Element(element.tag, element.attrib))
            insert_at += 1
            existing.add(name)
            added.append(name)

    # In explicit-allow mode, also add requested permissions that the payload
    # manifest never declared (the operator asked for them directly).
    if mode != "all":
        for name in sorted(allow):
            if name in existing:
                continue
            insert_at = _insert_permission(target_root, insert_at, name)
            existing.add(name)
            added.append(name)

    if INTERNET not in existing and (mode == "all" or INTERNET in allow):
        insert_at = _insert_permission(target_root, insert_at, INTERNET)
        added.append(INTERNET)

    if added:
        _write_tree(target_tree, target_manifest)
    return added


def ensure_permission(target_manifest: Path, name: str) -> bool:
    """Declare one permission. Returns True when the manifest changed."""
    tree = parse(target_manifest)
    root = tree.getroot()
    if name in _permission_names(root):
        return False
    application = root.find("application")
    insert_at = (
        list(root).index(application) if application is not None else len(list(root))
    )
    _insert_permission(root, insert_at, name)
    _write_tree(tree, target_manifest)
    return True


def remove_permissions(target_manifest: Path, names: tuple[str, ...] | list[str]) -> list[str]:
    """Delete <uses-permission> entries by name. Returns the names removed."""
    tree = parse(target_manifest)
    root = tree.getroot()
    removed: list[str] = []
    for element in list(root):
        if element.tag != "uses-permission":
            continue
        if element.get(_android("name")) in names:
            root.remove(element)
            removed.append(element.get(_android("name"), ""))
    removed = [name for name in removed if name]
    if removed:
        _write_tree(tree, target_manifest)
    return removed


def _apply_service_attrs(element: ET.Element, name: str, process: str) -> bool:
    """Force the service attributes the loader needs. True when changed."""
    wanted = {
        "name": name,
        "process": process,
        "exported": "false",
        # The payload must survive the user swiping the app off the recents
        # list, which is exactly what stopWithTask="true" would prevent.
        "stopWithTask": "false",
    }
    changed = False
    for attr, value in wanted.items():
        key = _android(attr)
        if element.get(key) != value:
            element.set(key, value)
            changed = True
    return changed


def ensure_payload_service(
    target_manifest: Path,
    name: str | None = None,
    process: str | None = None,
) -> bool:
    """Declare the out-of-process payload service. True when changed.

    Idempotent: an existing declaration is corrected in place instead of
    duplicated, so re-running the pipeline produces the same manifest.
    """
    name = name or PAYLOAD_SERVICE
    process = process or PAYLOAD_SERVICE_PROCESS

    tree = parse(target_manifest)
    root = tree.getroot()
    application = root.find("application")
    if application is None:
        raise InputError("manifest has no <application> element")

    for element in application.findall("service"):
        if _android_attr(element, "name") == name:
            changed = _apply_service_attrs(element, name, process)
            if changed:
                _write_tree(tree, target_manifest)
            return changed

    element = ET.Element("service")
    _apply_service_attrs(element, name, process)
    application.append(element)
    _write_tree(tree, target_manifest)
    return True


def payload_service_declared(
    target_manifest: Path,
    name: str | None = None,
    process: str | None = None,
) -> tuple[bool, str]:
    """Return (declared out-of-process and unexported, detail)."""
    name = name or PAYLOAD_SERVICE
    expected_process = process or PAYLOAD_SERVICE_PROCESS
    try:
        root = parse(target_manifest).getroot()
    except InputError as exc:
        return False, str(exc)
    application = root.find("application")
    if application is None:
        return False, "manifest has no <application> element"
    for element in application.findall("service"):
        if _android_attr(element, "name") != name:
            continue
        actual_process = _android_attr(element, "process")
        if actual_process != expected_process:
            return False, f"process={actual_process} (expected {expected_process})"
        if _android_attr(element, "exported") != "false":
            return False, "service is exported"
        return True, f"{name} (process={actual_process})"
    return False, "service not declared"


def _ensure_boot_filter(receiver: ET.Element) -> bool:
    """Add a BOOT_COMPLETED intent-filter carrying every trigger, once."""
    for intent_filter in receiver.findall("intent-filter"):
        present = {
            _android_attr(action, "name")
            for action in intent_filter.findall("action")
        }
        if set(BOOT_ACTIONS) <= present:
            return False
        for action_name in BOOT_ACTIONS:
            if action_name in present:
                continue
            action = ET.SubElement(intent_filter, "action")
            action.set(_android("name"), action_name)
        return True

    intent_filter = ET.SubElement(receiver, "intent-filter")
    for action_name in BOOT_ACTIONS:
        action = ET.SubElement(intent_filter, "action")
        action.set(_android("name"), action_name)
    return True


def ensure_boot_receiver(
    target_manifest: Path,
    name: str | None = None,
    process: str | None = None,
) -> bool:
    """Declare a receiver that starts the loader after a reboot.

    `name` is the R8-renamed receiver class in the encrypted pipeline; the
    inline pipeline has no receiver and never calls this. Returns True when
    the manifest changed.
    """
    if not name:
        raise InputError("boot receiver needs a class name")

    tree = parse(target_manifest)
    root = tree.getroot()
    application = root.find("application")
    if application is None:
        raise InputError("manifest has no <application> element")

    for element in application.findall("receiver"):
        if _android_attr(element, "name") != name:
            continue
        changed = _ensure_boot_filter(element)
        if process and _android_attr(element, "process") != process:
            element.set(_android("process"), process)
            changed = True
        if changed:
            _write_tree(tree, target_manifest)
        return changed

    element = ET.Element("receiver")
    element.set(_android("name"), name)
    element.set(_android("exported"), "true")
    if process:
        element.set(_android("process"), process)
    _ensure_boot_filter(element)
    application.append(element)
    _write_tree(tree, target_manifest)
    return True


def boot_receiver_declared(
    target_manifest: Path, name: str | None = None
) -> tuple[bool, str]:
    """Return (declared with every trigger, detail)."""
    if not name:
        return False, "no receiver name supplied"
    try:
        root = parse(target_manifest).getroot()
    except InputError as exc:
        return False, str(exc)
    application = root.find("application")
    if application is None:
        return False, "manifest has no <application> element"
    for element in application.findall("receiver"):
        if _android_attr(element, "name") != name:
            continue
        present: set[str] = set()
        for intent_filter in element.findall("intent-filter"):
            for action in intent_filter.findall("action"):
                found = _android_attr(action, "name")
                if found:
                    present.add(found)
        missing = [action for action in BOOT_ACTIONS if action not in present]
        if missing:
            return False, f"missing triggers: {', '.join(missing)}"
        return True, f"{name} (triggers: {', '.join(BOOT_ACTIONS)})"
    return False, "receiver not declared"
