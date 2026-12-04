import { FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import bgUsbGuard from "./assets/bg-usb-guard.jpg";
import logoUsbGuard from "./assets/logo-usb-guard.png";
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  EyeOff,
  FolderLock,
  HardDrive,
  KeyRound,
  Lock,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Unlock,
  Usb,
  X,
} from "lucide-react";

interface PrivilegeStatus {
  isElevated: boolean;
  message: string;
}

interface VeraCryptStatus {
  installed: boolean;
  veracryptExe: string | null;
  veracryptFormatExe: string | null;
  message: string;
}

interface UsbDriveInfo {
  driveLetter: string;
  volumeLabel: string;
  fileSystem: string;
  totalBytes: number;
  freeBytes: number;
  isReadOnly: boolean;
  model: string | null;
  serialNumber: string | null;
  pnpDeviceId: string | null;
  vaultExists: boolean;
  vaultPath: string;
  vaultSizeBytes: number | null;
  vaultStatus: string;
}

interface MountLettersInfo {
  availableLetters: string[];
  mountedLetters: string[];
}

interface DriveActionResult {
  driveLetter: string;
  success: boolean;
  message: string;
}

type ScanStatus = "Clean" | "ThreatDetected" | "ScanUnavailable" | "Error";

interface ThreatDetection {
  threatName: string;
  threatType: string;
  affectedPaths: string[];
}

interface DriveScanResult {
  driveLetter: string;
  status: ScanStatus;
  threatName: string | null;
  threatType: string | null;
  affectedPaths: string[];
  detections: ThreatDetection[];
  message: string;
  scanner: string;
  scannedAtEpochMs: number;
}

interface ScanStartedPayload {
  driveLetter: string;
}

interface FeedbackMessage {
  kind: "success" | "error" | "info";
  text: string;
}

type VaultTab = "create" | "unlock" | "lock";

const CONTAINER_SIZES = ["100M", "256M", "512M", "1G", "2G", "4G"] as const;
const CONTAINER_FILESYSTEMS = ["NTFS", "FAT", "ExFAT"] as const;

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 GB";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / 1024 ** idx;
  return `${value.toFixed(idx >= 2 ? 1 : 0)} ${units[idx]}`;
}

function getVaultBadgeClasses(drive: UsbDriveInfo): string {
  if (drive.isReadOnly) {
    return "border-mahogany bg-mahogany/40 text-curtain";
  }
  if (drive.vaultExists) {
    return "border-curtain/40 bg-patina/50 text-curtain";
  }
  return "border-patina/70 bg-vinyl/80 text-[#c9d6d4]";
}

function getScanBadgeClasses(status: ScanStatus | "Scanning"): string {
  switch (status) {
    case "Scanning":
      return "border-curtain/50 bg-mahogany/35 text-curtain";
    case "Clean":
      return "border-patina bg-patina/45 text-[#d7ece6]";
    case "ThreatDetected":
      return "border-[#c95b42]/70 bg-[#592118]/80 text-[#ffd8cf]";
    case "ScanUnavailable":
      return "border-curtain/45 bg-mahogany/45 text-curtain";
    case "Error":
      return "border-[#c95b42]/60 bg-[#592118]/65 text-[#ffd8cf]";
  }
}

export function App() {
  const [privilege, setPrivilege] = useState<PrivilegeStatus | null>(null);
  const [veraCrypt, setVeraCrypt] = useState<VeraCryptStatus | null>(null);
  const [drives, setDrives] = useState<UsbDriveInfo[]>([]);
  const [mountLetters, setMountLetters] = useState<MountLettersInfo>({
    availableLetters: [],
    mountedLetters: [],
  });

  const [scanResults, setScanResults] = useState<Record<string, DriveScanResult>>({});
  const [scanningDrives, setScanningDrives] = useState<string[]>([]);
  const [dismissedAlerts, setDismissedAlerts] = useState<string[]>([]);

  const [activeTab, setActiveTab] = useState<VaultTab>("create");
  const [selectedDrive, setSelectedDrive] = useState<string>("");
  const [mountLetter, setMountLetter] = useState<string>("Z:");
  const [dismountLetter, setDismountLetter] = useState<string>("");

  const [containerSize, setContainerSize] = useState<string>("512M");
  const [filesystem, setFilesystem] = useState<string>("NTFS");

  const [pin, setPin] = useState<string>("");
  const [confirmPin, setConfirmPin] = useState<string>("");
  const [unlockPin, setUnlockPin] = useState<string>("");
  const [showPin, setShowPin] = useState<boolean>(false);

  const [showSplash, setShowSplash] = useState<boolean>(true);
  const [bootProgress, setBootProgress] = useState<number>(20);
  const [bootStep, setBootStep] = useState<string>(
    "Checking Administrator privileges & VeraCrypt...",
  );

  const [loadingDrives, setLoadingDrives] = useState<boolean>(true);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [elevating, setElevating] = useState<boolean>(false);
  const [feedback, setFeedback] = useState<FeedbackMessage | null>(null);

  const syncDriveSelections = useCallback(
    (detectedDrives: UsbDriveInfo[], letters: MountLettersInfo) => {
      setSelectedDrive((prev) => {
        if (prev && detectedDrives.some((d) => d.driveLetter === prev)) {
          return prev;
        }
        return detectedDrives[0]?.driveLetter ?? "";
      });

      setMountLetter((prev) => {
        if (prev && letters.availableLetters.includes(prev)) {
          return prev;
        }
        return letters.availableLetters[0] ?? "Z:";
      });

      setDismountLetter((prev) => {
        if (prev && letters.mountedLetters.includes(prev)) {
          return prev;
        }
        return letters.mountedLetters[0] ?? "";
      });
    },
    [],
  );

  const loadEnvironment = useCallback(async () => {
    setLoadingDrives(true);
    try {
      const [
        privStatus,
        vcStatus,
        detectedDrives,
        letters,
        cachedScans,
        activeScans,
        dismissed,
      ] = await Promise.all([
        invoke<PrivilegeStatus>("get_privilege_status"),
        invoke<VeraCryptStatus>("check_veracrypt_status"),
        invoke<UsbDriveInfo[]>("list_usb_drives"),
        invoke<MountLettersInfo>("get_mount_letters"),
        invoke<Record<string, DriveScanResult>>("get_drive_scan_results"),
        invoke<string[]>("get_scanning_drives"),
        invoke<string[]>("get_dismissed_alerts"),
      ]);

      setPrivilege(privStatus);
      setVeraCrypt(vcStatus);
      setDrives(detectedDrives);
      setMountLetters(letters);
      setScanResults(cachedScans);
      setScanningDrives(activeScans);
      setDismissedAlerts(dismissed);
      syncDriveSelections(detectedDrives, letters);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setFeedback({
        kind: "error",
        text: `Unable to query Windows USB backend: ${message}`,
      });
    } finally {
      setLoadingDrives(false);
    }
  }, [syncDriveSelections]);

  useEffect(() => {
    let cancelled = false;

    async function initializeApp() {
      setBootProgress(25);
      setBootStep("Checking Administrator privileges & VeraCrypt...");

      const envPromise = loadEnvironment();

      await new Promise((r) => setTimeout(r, 450));
      if (cancelled) return;
      setBootProgress(60);
      setBootStep("Enumerating removable USB volumes...");

      await Promise.all([envPromise, new Promise((r) => setTimeout(r, 650))]);
      if (cancelled) return;
      setBootProgress(92);
      setBootStep("Arming Windows Defender USB monitor...");

      await new Promise((r) => setTimeout(r, 400));
      if (cancelled) return;
      setBootProgress(100);
      setBootStep("USB Guard ready");

      await new Promise((r) => setTimeout(r, 200));
      if (!cancelled) {
        setShowSplash(false);
      }
    }

    void initializeApp();

    return () => {
      cancelled = true;
    };
  }, [loadEnvironment]);

  useEffect(() => {
    let active = true;
    const unlisteners: Array<() => void> = [];

    async function subscribeEvents() {
      const u1 = await listen<UsbDriveInfo[]>("usb-drives-changed", async (event) => {
        if (!active) return;
        const updatedDrives = event.payload;
        setDrives(updatedDrives);
        try {
          const letters = await invoke<MountLettersInfo>("get_mount_letters");
          if (!active) return;
          setMountLetters(letters);
          syncDriveSelections(updatedDrives, letters);
        } catch {
          // Keep current mount letters if transient query fails.
        }
      });
      unlisteners.push(u1);

      const u2 = await listen<ScanStartedPayload>("usb-scan-started", (event) => {
        if (!active) return;
        const { driveLetter } = event.payload;
        setScanningDrives((prev) => (prev.includes(driveLetter) ? prev : [...prev, driveLetter]));
      });
      unlisteners.push(u2);

      const u3 = await listen<DriveScanResult>("usb-scan-completed", (event) => {
        if (!active) return;
        const result = event.payload;
        setScanningDrives((prev) => prev.filter((d) => d !== result.driveLetter));
        setScanResults((prev) => ({ ...prev, [result.driveLetter]: result }));
      });
      unlisteners.push(u3);

      const u4 = await listen<DriveScanResult>("usb-threat-detected", (event) => {
        if (!active) return;
        const result = event.payload;
        setScanResults((prev) => ({ ...prev, [result.driveLetter]: result }));
        setDismissedAlerts((prev) => prev.filter((d) => d !== result.driveLetter));
      });
      unlisteners.push(u4);
    }

    void subscribeEvents();

    return () => {
      active = false;
      for (const unlisten of unlisteners) {
        unlisten();
      }
    };
  }, [syncDriveSelections]);

  const activeDriveInfo = useMemo(
    () => drives.find((d) => d.driveLetter === selectedDrive) ?? null,
    [drives, selectedDrive],
  );

  const activeThreatAlerts = useMemo(() => {
    const connectedSet = new Set(drives.map((d) => d.driveLetter));
    return Object.values(scanResults).filter(
      (res) =>
        connectedSet.has(res.driveLetter) &&
        res.status === "ThreatDetected" &&
        !dismissedAlerts.includes(res.driveLetter),
    );
  }, [drives, scanResults, dismissedAlerts]);

  const createChecks = useMemo(() => {
    const lengthValid = pin.length >= 6 && pin.length <= 64;
    const matches = pin.length > 0 && pin === confirmPin;
    const hasDrive = selectedDrive.length > 0;
    const vcReady = veraCrypt?.installed ?? false;
    return {
      lengthValid,
      matches,
      hasDrive,
      vcReady,
      canSubmit: lengthValid && matches && hasDrive && vcReady && !submitting,
    };
  }, [pin, confirmPin, selectedDrive, veraCrypt, submitting]);

  async function handleElevate() {
    setElevating(true);
    setFeedback(null);
    try {
      await invoke("relaunch_as_admin");
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setFeedback({ kind: "error", text: message });
      setElevating(false);
    }
  }

  async function handleScanDrive(driveLetter: string) {
    setFeedback(null);
    setDismissedAlerts((prev) => prev.filter((d) => d !== driveLetter));
    try {
      const result = await invoke<DriveScanResult>("scan_usb_drive", { driveLetter });
      setScanResults((prev) => ({ ...prev, [driveLetter]: result }));
      if (result.status === "Clean") {
        setFeedback({ kind: "success", text: result.message });
      } else if (result.status !== "ThreatDetected") {
        setFeedback({ kind: "error", text: result.message });
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setFeedback({ kind: "error", text: message });
    }
  }

  async function handleDismissAlert(driveLetter: string) {
    setDismissedAlerts((prev) => (prev.includes(driveLetter) ? prev : [...prev, driveLetter]));
    try {
      await invoke("dismiss_threat_alert", { driveLetter });
    } catch {
      // Keep UI dismissed locally even if IPC fails.
    }
  }

  async function handleCreateVault(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!createChecks.canSubmit) return;

    setSubmitting(true);
    setFeedback(null);
    try {
      const result = await invoke<DriveActionResult>("configure_drive_pin", {
        driveLetter: selectedDrive,
        pin,
        confirmPin,
        containerSize,
        filesystem,
      });
      setFeedback({
        kind: result.success ? "success" : "error",
        text: result.message,
      });
      if (result.success) {
        setPin("");
        setConfirmPin("");
      }
      await loadEnvironment();
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setFeedback({ kind: "error", text: message });
    } finally {
      setSubmitting(false);
    }
  }

  async function handleUnlockVault(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedDrive || !mountLetter || !unlockPin || submitting) return;

    setSubmitting(true);
    setFeedback(null);
    try {
      const result = await invoke<DriveActionResult>("unlock_usb_drive", {
        driveLetter: selectedDrive,
        mountLetter,
        pin: unlockPin,
      });
      setFeedback({
        kind: result.success ? "success" : "error",
        text: result.message,
      });
      if (result.success) {
        setUnlockPin("");
        setDismountLetter(result.driveLetter);
      }
      await loadEnvironment();
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setFeedback({ kind: "error", text: message });
    } finally {
      setSubmitting(false);
    }
  }

  async function handleLockVolume(targetMountLetter: string) {
    if (!targetMountLetter || submitting) return;

    setSubmitting(true);
    setFeedback(null);
    try {
      const result = await invoke<DriveActionResult>("lock_usb_drive", {
        mountLetter: targetMountLetter,
      });
      setFeedback({
        kind: result.success ? "success" : "error",
        text: result.message,
      });
      await loadEnvironment();
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setFeedback({ kind: "error", text: message });
    } finally {
      setSubmitting(false);
    }
  }

  if (showSplash) {
    return (
      <div
        className="min-h-screen w-full overflow-hidden bg-vinyl bg-cover bg-center bg-fixed text-[#f5ede2]"
        style={{ backgroundImage: `url(${bgUsbGuard})` }}
      >
        <div className="flex min-h-screen w-full items-center justify-center bg-gradient-to-br from-vinyl/85 via-vinyl/75 to-olive/85 px-6 backdrop-blur-[2px]">
          <div className="flex w-full max-w-md flex-col items-center rounded-3xl border border-patina/75 bg-olive/85 px-8 py-10 text-center shadow-2xl shadow-vinyl/80 backdrop-blur-md">
            <div className="relative mb-6 flex items-center justify-center">
              <div className="absolute -inset-3 rounded-3xl bg-curtain/15 blur-xl" />
              <img
                src={logoUsbGuard}
                alt="USB Guard logo"
                className="relative h-24 w-24 rounded-2xl border border-curtain/50 object-cover shadow-xl shadow-vinyl/80"
              />
            </div>

            <h1 className="text-2xl font-semibold tracking-tight text-[#fff5ea]">USB Guard</h1>
            <p className="mt-1.5 text-xs tracking-wide text-[#b7c7c5]">
              Defender USB Threat Scanner &amp; VeraCrypt Vault
            </p>

            <div className="mt-7 w-full">
              <div className="h-2 w-full overflow-hidden rounded-full border border-patina/60 bg-vinyl/90">
                <div
                  className="h-full rounded-full bg-gradient-to-r from-mahogany via-curtain to-[#ffe1be] transition-all duration-300 ease-out"
                  style={{ width: `${bootProgress}%` }}
                />
              </div>
              <div className="mt-3 flex items-center justify-between text-xs">
                <span className="text-[#d6e0de]">{bootStep}</span>
                <span className="font-mono font-semibold text-curtain">{bootProgress}%</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div
      className="min-h-screen w-full overflow-x-hidden bg-vinyl bg-cover bg-center bg-fixed text-[#f5ede2]"
      style={{ backgroundImage: `url(${bgUsbGuard})` }}
    >
      <div className="min-h-screen w-full bg-gradient-to-br from-vinyl/80 via-vinyl/65 to-olive/80 backdrop-blur-[1px]">
        <div className="mx-auto flex min-h-screen w-full max-w-6xl flex-col justify-center gap-5 px-6 py-6">
          {/* Header */}
          <header className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-patina/70 bg-olive/85 px-5 py-4 shadow-xl shadow-vinyl/70 backdrop-blur-md">
            <div className="flex items-center gap-3.5">
              <img
                src={logoUsbGuard}
                alt="USB Guard logo"
                className="h-11 w-11 rounded-xl border border-curtain/45 object-cover shadow-md shadow-vinyl/60"
              />
              <div>
                <h1 className="text-xl font-semibold tracking-tight text-[#fff5ea]">USB Guard</h1>
                <p className="text-xs text-[#b7c7c5]">
                  Automatic USB Defender threat scanning &amp; VeraCrypt container management
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-end gap-2.5">
              {veraCrypt && (
                <div
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium ${
                    veraCrypt.installed
                      ? "border-patina bg-patina/40 text-curtain"
                      : "border-[#c95b42]/60 bg-[#592118]/70 text-[#ffd8cf]"
                  }`}
                  title={veraCrypt.message}
                >
                  <FolderLock className="h-3.5 w-3.5" />
                  <span>{veraCrypt.installed ? "VeraCrypt Ready" : "VeraCrypt Missing"}</span>
                </div>
              )}

              {privilege && (
                <div
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium ${
                    privilege.isElevated
                      ? "border-patina bg-patina/50 text-[#e4f2ee]"
                      : "border-curtain/45 bg-mahogany/45 text-curtain"
                  }`}
                  title={privilege.message}
                >
                  {privilege.isElevated ? (
                    <ShieldCheck className="h-3.5 w-3.5 text-curtain" />
                  ) : (
                    <ShieldAlert className="h-3.5 w-3.5 text-curtain" />
                  )}
                  <span>{privilege.isElevated ? "Administrator" : "Standard User"}</span>
                </div>
              )}

              {privilege && !privilege.isElevated && (
                <button
                  type="button"
                  onClick={() => void handleElevate()}
                  disabled={elevating}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-curtain/50 bg-mahogany/60 px-3 py-1.5 text-xs font-semibold text-curtain transition hover:bg-mahogany disabled:opacity-50"
                >
                  <ShieldCheck className="h-3.5 w-3.5" />
                  <span>{elevating ? "Requesting UAC..." : "Relaunch as Admin"}</span>
                </button>
              )}

              <button
                type="button"
                onClick={() => void loadEnvironment()}
                disabled={loadingDrives}
                className="inline-flex items-center gap-2 rounded-lg border border-patina bg-vinyl/90 px-3 py-1.5 text-xs font-medium text-[#f5ede2] transition hover:border-curtain/60 hover:text-curtain disabled:opacity-50"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loadingDrives ? "animate-spin" : ""}`} />
                <span>Scan Drives</span>
              </button>
            </div>
          </header>

          {/* Threat Detection Alert Banner(s) */}
          {activeThreatAlerts.map((alert) => (
            <div
              key={alert.driveLetter}
              role="alert"
              className="flex flex-col gap-3 rounded-xl border border-[#c95b42]/70 bg-[#4d1c15]/85 px-4 py-3.5 text-sm text-[#ffe3dc] shadow-lg shadow-vinyl/70 backdrop-blur-md"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="flex items-start gap-3">
                  <ShieldX className="mt-0.5 h-5 w-5 shrink-0 text-curtain" />
                  <div>
                    <p className="font-semibold text-[#fff2ee]">
                      Threat Detected on USB Drive {alert.driveLetter} —{" "}
                      {alert.threatType ?? "Malware"}
                      {alert.threatName ? ` (${alert.threatName})` : ""}
                    </p>
                    {alert.affectedPaths.length > 0 ? (
                      <p className="mt-1 font-mono text-xs text-curtain/90">
                        Affected path{alert.affectedPaths.length > 1 ? "s" : ""}:{" "}
                        {alert.affectedPaths.join(", ")}
                      </p>
                    ) : (
                      <p className="mt-1 text-xs text-[#f6cec4]">{alert.message}</p>
                    )}
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void handleScanDrive(alert.driveLetter)}
                    disabled={scanningDrives.includes(alert.driveLetter)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-curtain/40 bg-mahogany/70 px-2.5 py-1 text-xs font-medium text-curtain transition hover:bg-mahogany disabled:opacity-50"
                  >
                    <ScanSearch className="h-3.5 w-3.5" />
                    <span>
                      {scanningDrives.includes(alert.driveLetter) ? "Scanning..." : "Re-scan"}
                    </span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleDismissAlert(alert.driveLetter)}
                    className="inline-flex items-center gap-1 rounded-lg border border-patina/70 bg-vinyl/80 px-2.5 py-1 text-xs font-medium text-[#f5ede2] transition hover:border-curtain/50"
                  >
                    <X className="h-3.5 w-3.5" />
                    <span>Dismiss</span>
                  </button>
                </div>
              </div>
            </div>
          ))}

          {/* VeraCrypt Availability Warning */}
          {veraCrypt && !veraCrypt.installed && (
            <div className="flex items-start gap-3 rounded-xl border border-[#c95b42]/50 bg-mahogany/40 px-4 py-3 text-xs sm:text-sm text-[#ffe6df] backdrop-blur-md">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-curtain" />
              <div>
                <p className="font-medium text-curtain">VeraCrypt installation required</p>
                <p className="mt-0.5 text-xs text-[#f2d6c7]">{veraCrypt.message}</p>
              </div>
            </div>
          )}

          {/* Elevation Prompt Banner when running un-elevated */}
          {privilege && !privilege.isElevated && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-curtain/40 bg-mahogany/45 px-4 py-3 text-sm text-[#f9e7d4] backdrop-blur-md">
              <div className="flex items-center gap-2.5">
                <ShieldAlert className="h-4 w-4 shrink-0 text-curtain" />
                <p className="text-xs sm:text-sm">
                  Running as Standard User. Administrator privileges are required to create, mount,
                  or dismount VeraCrypt containers.
                </p>
              </div>
              <button
                type="button"
                onClick={() => void handleElevate()}
                disabled={elevating}
                className="inline-flex items-center gap-1.5 rounded-lg bg-curtain px-3 py-1.5 text-xs font-semibold text-vinyl transition hover:bg-[#ffd4a6] disabled:opacity-50"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                <span>{elevating ? "Elevating..." : "Relaunch as Administrator"}</span>
              </button>
            </div>
          )}

          {/* Feedback Banner */}
          {feedback && (
            <div
              className={`flex items-start gap-3 rounded-xl border px-4 py-3 text-sm backdrop-blur-md ${
                feedback.kind === "success"
                  ? "border-curtain/45 bg-patina/55 text-[#f7eee2]"
                  : feedback.kind === "error"
                    ? "border-[#c95b42]/60 bg-[#4d1c15]/80 text-[#ffe3dc]"
                    : "border-patina bg-olive/80 text-[#f5ede2]"
              }`}
            >
              {feedback.kind === "success" ? (
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-curtain" />
              ) : (
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-curtain" />
              )}
              <p className="leading-relaxed">{feedback.text}</p>
            </div>
          )}

          {/* Main Grid */}
          <div className="grid grid-cols-1 items-stretch gap-6 md:grid-cols-12">
            {/* Left Column: Connected USB Drives */}
            <section className="flex h-full flex-col gap-4 rounded-2xl border border-patina/70 bg-olive/85 p-5 shadow-2xl shadow-vinyl/70 backdrop-blur-md md:col-span-6">
              <div className="flex items-center justify-between border-b border-patina/50 pb-3">
                <div className="flex items-center gap-2">
                  <HardDrive className="h-4 w-4 text-curtain" />
                  <h2 className="text-sm font-semibold text-[#fff5ea]">Connected USB Drives</h2>
                </div>
                <span className="rounded-full border border-patina/80 bg-vinyl/80 px-2.5 py-0.5 text-xs text-curtain">
                  {drives.length} detected
                </span>
              </div>

              {loadingDrives ? (
                <div className="flex flex-1 flex-col items-center justify-center rounded-xl border border-dashed border-patina/70 bg-vinyl/50 py-12 text-center">
                  <RefreshCw className="mb-2.5 h-6 w-6 animate-spin text-curtain" />
                  <p className="text-sm text-[#c7d5d3]">Scanning Windows USB volumes...</p>
                </div>
              ) : drives.length === 0 ? (
                <div className="flex flex-1 flex-col items-center justify-center rounded-xl border border-dashed border-patina/70 bg-vinyl/50 px-4 py-12 text-center">
                  <Usb className="mb-3 h-7 w-7 text-patina" />
                  <p className="text-sm font-medium text-[#f5ede2]">
                    No removable USB drives found
                  </p>
                  <p className="mt-1 max-w-xs text-xs text-[#9cb2af]">
                    Insert a USB flash drive to trigger an automatic Windows Defender scan and
                    manage its VeraCrypt vault.
                  </p>
                </div>
              ) : (
                <ul className="flex flex-1 flex-col gap-3">
                  {drives.map((drive) => {
                    const isSelected = drive.driveLetter === selectedDrive;
                    const isScanning = scanningDrives.includes(drive.driveLetter);
                    const scanResult = scanResults[drive.driveLetter];
                    const scanBadgeState = isScanning ? "Scanning" : scanResult?.status;

                    return (
                      <li
                        key={drive.driveLetter}
                        className={`rounded-xl border p-3.5 transition ${
                          scanResult?.status === "ThreatDetected"
                            ? "border-[#c95b42]/70 bg-[#4d1c15]/55"
                            : isSelected
                              ? "border-curtain/75 bg-mahogany/30 shadow-md shadow-vinyl/50"
                              : "border-patina/60 bg-vinyl/70 hover:border-patina"
                        }`}
                      >
                        <div className="flex items-start justify-between gap-3">
                          <button
                            type="button"
                            onClick={() => setSelectedDrive(drive.driveLetter)}
                            className="flex-1 text-left"
                          >
                            <div className="flex items-center gap-2">
                              <span className="rounded-md border border-curtain/30 bg-mahogany/55 px-2 py-0.5 font-mono text-xs font-semibold text-curtain">
                                {drive.driveLetter}
                              </span>
                              <span className="text-sm font-medium text-[#fff5ea]">
                                {drive.volumeLabel}
                              </span>
                            </div>
                            <p className="mt-1.5 text-xs text-[#b7c7c5]">
                              {drive.model ?? "USB Storage Volume"} · {drive.fileSystem} ·{" "}
                              {formatBytes(drive.totalBytes)}
                            </p>
                          </button>

                          <div className="flex flex-col items-end gap-1.5">
                            <span
                              className={`rounded-md border px-2 py-0.5 text-[11px] font-medium ${getVaultBadgeClasses(
                                drive,
                              )}`}
                            >
                              {drive.vaultStatus}
                            </span>

                            {scanBadgeState && (
                              <span
                                className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium ${getScanBadgeClasses(
                                  scanBadgeState,
                                )}`}
                                title={scanResult?.message}
                              >
                                {isScanning && <RefreshCw className="h-3 w-3 animate-spin" />}
                                {scanBadgeState === "Scanning"
                                  ? "Defender Scanning..."
                                  : scanBadgeState === "Clean"
                                    ? "Defender Clean"
                                    : scanBadgeState === "ThreatDetected"
                                      ? `Threat: ${scanResult?.threatType ?? "Malware"}`
                                      : scanBadgeState === "ScanUnavailable"
                                        ? "Defender Unavailable"
                                        : "Scan Error"}
                              </span>
                            )}
                          </div>
                        </div>

                        {scanResult?.status === "ThreatDetected" && (
                          <div className="mt-2.5 rounded-lg border border-[#c95b42]/50 bg-vinyl/85 px-2.5 py-2 text-[11px] text-[#ffd8cf]">
                            <p className="font-semibold">
                              {scanResult.threatName ?? "Detected Threat"} (
                              {scanResult.threatType ?? "Malware"})
                            </p>
                            {scanResult.affectedPaths.length > 0 && (
                              <p className="mt-0.5 truncate font-mono text-curtain/90">
                                {scanResult.affectedPaths.join(", ")}
                              </p>
                            )}
                          </div>
                        )}

                        <div className="mt-3 flex items-center justify-between border-t border-patina/40 pt-2.5 text-[11px] text-[#9cb2af]">
                          <span>
                            {formatBytes(drive.freeBytes)} free
                            {drive.vaultExists && drive.vaultSizeBytes
                              ? ` · Vault ${formatBytes(drive.vaultSizeBytes)}`
                              : ""}
                            {drive.isReadOnly ? " · Read-Only" : ""}
                          </span>

                          <div className="flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => void handleScanDrive(drive.driveLetter)}
                              disabled={isScanning}
                              className="inline-flex items-center gap-1 rounded-md border border-patina bg-olive/90 px-2 py-0.5 text-[11px] font-medium text-[#f5ede2] transition hover:border-curtain/60 hover:text-curtain disabled:opacity-50"
                            >
                              <ScanSearch className="h-3 w-3" />
                              <span>
                                {isScanning ? "Scanning" : scanResult ? "Re-scan" : "Scan"}
                              </span>
                            </button>

                            {drive.vaultExists && (
                              <button
                                type="button"
                                onClick={() => {
                                  setSelectedDrive(drive.driveLetter);
                                  setActiveTab("unlock");
                                }}
                                className="inline-flex items-center gap-1 rounded-md border border-curtain/40 bg-mahogany/55 px-2 py-0.5 text-[11px] font-medium text-curtain transition hover:bg-mahogany"
                              >
                                <Unlock className="h-3 w-3" />
                                <span>Unlock</span>
                              </button>
                            )}
                          </div>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </section>

            {/* Right Column: VeraCrypt Vault & PIN Manager */}
            <section className="flex h-full flex-col gap-4 rounded-2xl border border-patina/70 bg-olive/85 p-5 shadow-2xl shadow-vinyl/70 backdrop-blur-md md:col-span-6">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-patina/50 pb-3">
                <div className="flex items-center gap-2">
                  <KeyRound className="h-4 w-4 text-curtain" />
                  <h2 className="text-sm font-semibold text-[#fff5ea]">VeraCrypt Vault Manager</h2>
                </div>

                <div className="inline-flex rounded-lg border border-patina/70 bg-vinyl/90 p-0.5 text-xs">
                  <button
                    type="button"
                    onClick={() => setActiveTab("create")}
                    className={`rounded-md px-2.5 py-1 font-medium transition ${
                      activeTab === "create"
                        ? "bg-curtain text-vinyl"
                        : "text-[#b7c7c5] hover:text-curtain"
                    }`}
                  >
                    Create Vault
                  </button>
                  <button
                    type="button"
                    onClick={() => setActiveTab("unlock")}
                    className={`rounded-md px-2.5 py-1 font-medium transition ${
                      activeTab === "unlock"
                        ? "bg-curtain text-vinyl"
                        : "text-[#b7c7c5] hover:text-curtain"
                    }`}
                  >
                    Unlock
                  </button>
                  <button
                    type="button"
                    onClick={() => setActiveTab("lock")}
                    className={`rounded-md px-2.5 py-1 font-medium transition ${
                      activeTab === "lock"
                        ? "bg-curtain text-vinyl"
                        : "text-[#b7c7c5] hover:text-curtain"
                    }`}
                  >
                    Lock
                  </button>
                </div>
              </div>

              {activeTab === "create" && (
                <form
                  onSubmit={(e) => void handleCreateVault(e)}
                  className="flex flex-1 flex-col justify-between gap-4"
                >
                  <div className="flex flex-col gap-3.5">
                    <div>
                      <label
                        htmlFor="create-target-drive"
                        className="mb-1.5 block text-xs font-medium text-[#e4d9cb]"
                      >
                        Target USB Drive
                      </label>
                      <select
                        id="create-target-drive"
                        value={selectedDrive}
                        onChange={(e) => setSelectedDrive(e.target.value)}
                        disabled={drives.length === 0}
                        className="w-full rounded-xl border border-patina/80 bg-vinyl/90 px-3 py-2 text-sm text-[#f5ede2] outline-none transition focus:border-curtain disabled:opacity-50"
                      >
                        {drives.length === 0 ? (
                          <option value="">No USB drive available</option>
                        ) : (
                          drives.map((drive) => (
                            <option key={drive.driveLetter} value={drive.driveLetter}>
                              {drive.driveLetter} — {drive.volumeLabel} (
                              {formatBytes(drive.freeBytes)} free)
                            </option>
                          ))
                        )}
                      </select>
                      {activeDriveInfo && (
                        <p className="mt-1 text-[11px] text-[#9cb2af]">
                          Container path:{" "}
                          <span className="font-mono text-curtain">
                            {activeDriveInfo.vaultPath}
                          </span>
                          {activeDriveInfo.vaultExists ? " (exists — /force will replace)" : ""}
                        </p>
                      )}
                    </div>

                    <div className="grid grid-cols-2 gap-3">
                      <div>
                        <label
                          htmlFor="container-size"
                          className="mb-1.5 block text-xs font-medium text-[#e4d9cb]"
                        >
                          Vault Size
                        </label>
                        <select
                          id="container-size"
                          value={containerSize}
                          onChange={(e) => setContainerSize(e.target.value)}
                          className="w-full rounded-xl border border-patina/80 bg-vinyl/90 px-3 py-2 text-sm text-[#f5ede2] outline-none transition focus:border-curtain"
                        >
                          {CONTAINER_SIZES.map((size) => (
                            <option key={size} value={size}>
                              {size}
                            </option>
                          ))}
                        </select>
                      </div>

                      <div>
                        <label
                          htmlFor="container-fs"
                          className="mb-1.5 block text-xs font-medium text-[#e4d9cb]"
                        >
                          Inner Filesystem
                        </label>
                        <select
                          id="container-fs"
                          value={filesystem}
                          onChange={(e) => setFilesystem(e.target.value)}
                          className="w-full rounded-xl border border-patina/80 bg-vinyl/90 px-3 py-2 text-sm text-[#f5ede2] outline-none transition focus:border-curtain"
                        >
                          {CONTAINER_FILESYSTEMS.map((fs) => (
                            <option key={fs} value={fs}>
                              {fs}
                            </option>
                          ))}
                        </select>
                      </div>
                    </div>

                    <div>
                      <label
                        htmlFor="pin-input"
                        className="mb-1.5 block text-xs font-medium text-[#e4d9cb]"
                      >
                        Vault PIN / Passphrase
                      </label>
                      <div className="relative">
                        <input
                          id="pin-input"
                          type={showPin ? "text" : "password"}
                          value={pin}
                          onChange={(e) => setPin(e.target.value)}
                          placeholder="Enter 6–64 character PIN"
                          autoComplete="new-password"
                          className="w-full rounded-xl border border-patina/80 bg-vinyl/90 py-2 pr-10 pl-3.5 text-sm text-[#f5ede2] placeholder:text-[#708887] outline-none transition focus:border-curtain"
                        />
                        <button
                          type="button"
                          onClick={() => setShowPin((prev) => !prev)}
                          aria-label={showPin ? "Hide PIN" : "Show PIN"}
                          className="absolute inset-y-0 right-2.5 flex items-center text-[#9cb2af] hover:text-curtain"
                        >
                          {showPin ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                        </button>
                      </div>
                    </div>

                    <div>
                      <label
                        htmlFor="confirm-pin-input"
                        className="mb-1.5 block text-xs font-medium text-[#e4d9cb]"
                      >
                        Confirm PIN / Passphrase
                      </label>
                      <input
                        id="confirm-pin-input"
                        type={showPin ? "text" : "password"}
                        value={confirmPin}
                        onChange={(e) => setConfirmPin(e.target.value)}
                        placeholder="Re-enter PIN to confirm"
                        autoComplete="new-password"
                        className="w-full rounded-xl border border-patina/80 bg-vinyl/90 px-3.5 py-2 text-sm text-[#f5ede2] placeholder:text-[#708887] outline-none transition focus:border-curtain"
                      />
                    </div>

                    <div className="rounded-xl border border-patina/60 bg-vinyl/70 p-3 text-xs">
                      <ul className="space-y-1 text-[#b7c7c5]">
                        <li className="flex items-center gap-2">
                          <span
                            className={`h-2 w-2 rounded-full ${
                              createChecks.vcReady ? "bg-curtain" : "bg-patina/60"
                            }`}
                          />
                          <span>VeraCrypt installed (AES + SHA-512)</span>
                        </li>
                        <li className="flex items-center gap-2">
                          <span
                            className={`h-2 w-2 rounded-full ${
                              createChecks.hasDrive ? "bg-curtain" : "bg-patina/60"
                            }`}
                          />
                          <span>Removable USB drive selected</span>
                        </li>
                        <li className="flex items-center gap-2">
                          <span
                            className={`h-2 w-2 rounded-full ${
                              createChecks.lengthValid ? "bg-curtain" : "bg-patina/60"
                            }`}
                          />
                          <span>6 to 64 characters (no control characters)</span>
                        </li>
                        <li className="flex items-center gap-2">
                          <span
                            className={`h-2 w-2 rounded-full ${
                              createChecks.matches ? "bg-curtain" : "bg-patina/60"
                            }`}
                          />
                          <span>PIN and confirmation match</span>
                        </li>
                      </ul>
                    </div>
                  </div>

                  <button
                    type="submit"
                    disabled={!createChecks.canSubmit}
                    className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-curtain px-4 py-2.5 text-sm font-semibold text-vinyl transition hover:bg-[#ffd4a6] disabled:cursor-not-allowed disabled:bg-patina/40 disabled:text-[#869b99]"
                  >
                    <FolderLock className="h-4 w-4" />
                    <span>{submitting ? "Creating Vault..." : "Create Encrypted Vault"}</span>
                  </button>
                </form>
              )}

              {activeTab === "unlock" && (
                <form
                  onSubmit={(e) => void handleUnlockVault(e)}
                  className="flex flex-1 flex-col justify-between gap-4"
                >
                  <div className="flex flex-col gap-4">
                    <div>
                      <label
                        htmlFor="unlock-target-drive"
                        className="mb-1.5 block text-xs font-medium text-[#e4d9cb]"
                      >
                        USB Drive Containing Vault
                      </label>
                      <select
                        id="unlock-target-drive"
                        value={selectedDrive}
                        onChange={(e) => setSelectedDrive(e.target.value)}
                        disabled={drives.length === 0}
                        className="w-full rounded-xl border border-patina/80 bg-vinyl/90 px-3 py-2.5 text-sm text-[#f5ede2] outline-none transition focus:border-curtain disabled:opacity-50"
                      >
                        {drives.length === 0 ? (
                          <option value="">No USB drive available</option>
                        ) : (
                          drives.map((drive) => (
                            <option key={drive.driveLetter} value={drive.driveLetter}>
                              {drive.driveLetter} — {drive.volumeLabel} ({drive.vaultStatus})
                            </option>
                          ))
                        )}
                      </select>
                      {activeDriveInfo && (
                        <p className="mt-1.5 text-xs text-[#9cb2af]">
                          Vault:{" "}
                          <span className="font-mono text-curtain">
                            {activeDriveInfo.vaultPath}
                          </span>
                        </p>
                      )}
                    </div>

                    <div>
                      <label
                        htmlFor="mount-letter"
                        className="mb-1.5 block text-xs font-medium text-[#e4d9cb]"
                      >
                        Mount As Drive Letter
                      </label>
                      <select
                        id="mount-letter"
                        value={mountLetter}
                        onChange={(e) => setMountLetter(e.target.value)}
                        disabled={mountLetters.availableLetters.length === 0}
                        className="w-full rounded-xl border border-patina/80 bg-vinyl/90 px-3 py-2.5 text-sm text-[#f5ede2] outline-none transition focus:border-curtain disabled:opacity-50"
                      >
                        {mountLetters.availableLetters.length === 0 ? (
                          <option value="">No free drive letters</option>
                        ) : (
                          mountLetters.availableLetters.map((letter) => (
                            <option key={letter} value={letter}>
                              {letter}
                            </option>
                          ))
                        )}
                      </select>
                    </div>

                    <div>
                      <label
                        htmlFor="unlock-pin-input"
                        className="mb-1.5 block text-xs font-medium text-[#e4d9cb]"
                      >
                        Vault PIN / Passphrase
                      </label>
                      <div className="relative">
                        <input
                          id="unlock-pin-input"
                          type={showPin ? "text" : "password"}
                          value={unlockPin}
                          onChange={(e) => setUnlockPin(e.target.value)}
                          placeholder="Enter vault PIN to unlock & mount"
                          autoComplete="current-password"
                          className="w-full rounded-xl border border-patina/80 bg-vinyl/90 py-2.5 pr-10 pl-3.5 text-sm text-[#f5ede2] placeholder:text-[#708887] outline-none transition focus:border-curtain"
                        />
                        <button
                          type="button"
                          onClick={() => setShowPin((prev) => !prev)}
                          aria-label={showPin ? "Hide PIN" : "Show PIN"}
                          className="absolute inset-y-0 right-2.5 flex items-center text-[#9cb2af] hover:text-curtain"
                        >
                          {showPin ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                        </button>
                      </div>
                    </div>
                  </div>

                  <button
                    type="submit"
                    disabled={
                      submitting ||
                      !(veraCrypt?.installed ?? false) ||
                      !activeDriveInfo?.vaultExists ||
                      !mountLetter ||
                      unlockPin.length === 0
                    }
                    className="mt-1 inline-flex w-full items-center justify-center gap-2 rounded-xl bg-curtain px-4 py-2.5 text-sm font-semibold text-vinyl transition hover:bg-[#ffd4a6] disabled:cursor-not-allowed disabled:bg-patina/40 disabled:text-[#869b99]"
                  >
                    <Unlock className="h-4 w-4" />
                    <span>{submitting ? "Mounting..." : `Unlock & Mount as ${mountLetter}`}</span>
                  </button>
                </form>
              )}

              {activeTab === "lock" && (
                <div className="flex flex-1 flex-col justify-between gap-4">
                  <div>
                    <label
                      htmlFor="dismount-letter"
                      className="mb-1.5 block text-xs font-medium text-[#e4d9cb]"
                    >
                      Mounted Drive Letter to Lock / Dismount
                    </label>
                    <select
                      id="dismount-letter"
                      value={dismountLetter}
                      onChange={(e) => setDismountLetter(e.target.value)}
                      className="w-full rounded-xl border border-patina/80 bg-vinyl/90 px-3 py-2.5 text-sm text-[#f5ede2] outline-none transition focus:border-curtain"
                    >
                      {mountLetters.mountedLetters.length === 0 ? (
                        <option value="">No active mounted drive letters detected</option>
                      ) : (
                        mountLetters.mountedLetters.map((letter) => (
                          <option key={letter} value={letter}>
                            {letter}
                          </option>
                        ))
                      )}
                    </select>
                    <p className="mt-1.5 text-xs text-[#9cb2af]">
                      Runs <span className="font-mono text-curtain">VeraCrypt.exe /q /d</span> and
                      falls back to <span className="font-mono text-curtain">/f</span> if files are
                      open.
                    </p>
                  </div>

                  <button
                    type="button"
                    onClick={() => void handleLockVolume(dismountLetter)}
                    disabled={submitting || !(veraCrypt?.installed ?? false) || !dismountLetter}
                    className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-mahogany px-4 py-2.5 text-sm font-semibold text-curtain transition hover:bg-[#864c31] disabled:cursor-not-allowed disabled:bg-patina/40 disabled:text-[#869b99]"
                  >
                    <Lock className="h-4 w-4" />
                    <span>
                      {submitting
                        ? "Dismounting..."
                        : dismountLetter
                          ? `Lock & Dismount ${dismountLetter}`
                          : "Select Mounted Drive"}
                    </span>
                  </button>
                </div>
              )}
            </section>
          </div>
        </div>
      </div>
    </div>
  );
}

export default App;
