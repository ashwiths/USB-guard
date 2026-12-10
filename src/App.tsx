import { FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { openUrl } from "@tauri-apps/plugin-opener";
import bgUsbGuard from "./assets/bg-usb-guard.jpg";
import heroUsbGuard from "./assets/hero-usb-guard.jpg";
import logoUsbGuard from "./assets/logo-usb-guard.png";
import {
  Activity,
  AlertTriangle,
  ArrowUp,
  ArrowUpRight,
  BookOpen,
  Check,
  CheckCircle2,
  ChevronDown,
  Cpu,
  Eye,
  EyeOff,
  FolderLock,
  HardDrive,
  KeyRound,
  Lock,
  RefreshCw,
  ScanSearch,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Sparkles,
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
  scannedFiles: number;
  durationMs: number;
}

type ScanModalStage = "prompt" | "scanning" | "clean" | "threat" | "error";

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

  const [pendingPrompts, setPendingPrompts] = useState<UsbDriveInfo[]>([]);
  const [scanModalDrive, setScanModalDrive] = useState<UsbDriveInfo | null>(null);
  const [scanModalStage, setScanModalStage] = useState<ScanModalStage>("prompt");
  const [scanElapsedSec, setScanElapsedSec] = useState<number>(0);
  const [scanErrorDetail, setScanErrorDetail] = useState<string | null>(null);
  const [remediating, setRemediating] = useState<boolean>(false);
  const [autoVaultCountdown, setAutoVaultCountdown] = useState<number | null>(null);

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
        prompts,
      ] = await Promise.all([
        invoke<PrivilegeStatus>("get_privilege_status"),
        invoke<VeraCryptStatus>("check_veracrypt_status"),
        invoke<UsbDriveInfo[]>("list_usb_drives"),
        invoke<MountLettersInfo>("get_mount_letters"),
        invoke<Record<string, DriveScanResult>>("get_drive_scan_results"),
        invoke<string[]>("get_scanning_drives"),
        invoke<string[]>("get_dismissed_alerts"),
        invoke<UsbDriveInfo[]>("get_pending_scan_prompts"),
      ]);

      setPrivilege(privStatus);
      setVeraCrypt(vcStatus);
      setDrives(detectedDrives);
      setMountLetters(letters);
      setScanResults(cachedScans);
      setScanningDrives(activeScans);
      setDismissedAlerts(dismissed);
      setPendingPrompts(prompts);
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
        setScanModalDrive((current) => {
          if (!current) return null;
          return updatedDrives.find((d) => d.driveLetter === current.driveLetter) ?? null;
        });
        setPendingPrompts((prev) =>
          prev.filter((p) => updatedDrives.some((d) => d.driveLetter === p.driveLetter)),
        );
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

      const uPrompt = await listen<UsbDriveInfo[]>("usb-scan-prompt", (event) => {
        if (!active) return;
        const newlyInserted = event.payload;
        if (newlyInserted.length === 0) return;

        setSelectedDrive(newlyInserted[0].driveLetter);
        setPendingPrompts((prev) => {
          const next = [...prev];
          for (const drive of newlyInserted) {
            const idx = next.findIndex((p) => p.driveLetter === drive.driveLetter);
            if (idx >= 0) {
              next[idx] = drive;
            } else {
              next.push(drive);
            }
          }
          return next;
        });
      });
      unlisteners.push(uPrompt);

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

  // Surface queued pendrive scan confirmation prompts once splash finishes.
  useEffect(() => {
    if (showSplash || scanModalDrive || pendingPrompts.length === 0) return;
    const nextDrive = pendingPrompts[0];
    setSelectedDrive(nextDrive.driveLetter);
    setAutoVaultCountdown(null);
    setScanErrorDetail(null);
    setScanModalDrive(nextDrive);
    setScanModalStage("prompt");
  }, [showSplash, scanModalDrive, pendingPrompts]);

  // Live elapsed-seconds counter while Defender is scanning.
  useEffect(() => {
    if (!scanModalDrive || scanModalStage !== "scanning") return;
    setScanElapsedSec(0);
    const timer = window.setInterval(() => {
      setScanElapsedSec((prev) => prev + 1);
    }, 1000);
    return () => window.clearInterval(timer);
  }, [scanModalDrive, scanModalStage]);

  const navigateToVaultWorkspace = useCallback(
    (driveInfo: UsbDriveInfo | null) => {
      if (driveInfo) {
        setSelectedDrive(driveInfo.driveLetter);
        setActiveTab(driveInfo.vaultExists ? "unlock" : "create");
      }
      setAutoVaultCountdown(null);
      setScanModalDrive(null);
      window.setTimeout(() => {
        const el = document.getElementById("workspace");
        if (el) {
          el.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      }, 60);
    },
    [],
  );

  // Automatic transition to Vault after a clean virus scan finishes.
  useEffect(() => {
    if (scanModalStage !== "clean" || autoVaultCountdown === null) return;
    if (autoVaultCountdown <= 0) {
      navigateToVaultWorkspace(scanModalDrive);
      return;
    }
    const timer = window.setTimeout(() => {
      setAutoVaultCountdown((prev) => (prev !== null ? prev - 1 : null));
    }, 1000);
    return () => window.clearTimeout(timer);
  }, [scanModalStage, autoVaultCountdown, scanModalDrive, navigateToVaultWorkspace]);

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

  const encryptedDriveCount = useMemo(
    () => drives.filter((d) => d.vaultExists).length,
    [drives],
  );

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

  async function handleClearPromptBackend(driveLetter: string) {
    setPendingPrompts((prev) => prev.filter((p) => p.driveLetter !== driveLetter));
    try {
      await invoke("dismiss_scan_prompt", { driveLetter });
    } catch {
      // Non-fatal if prompt was already cleared.
    }
  }

  async function handleStartModalScan(targetDrive: UsbDriveInfo) {
    await handleClearPromptBackend(targetDrive.driveLetter);
    setSelectedDrive(targetDrive.driveLetter);
    setAutoVaultCountdown(null);
    setScanErrorDetail(null);
    setScanModalDrive(targetDrive);
    setScanModalStage("scanning");
    await handleScanDrive(targetDrive.driveLetter, true);
  }

  async function handleSkipToVault(targetDrive: UsbDriveInfo) {
    await handleClearPromptBackend(targetDrive.driveLetter);
    navigateToVaultWorkspace(targetDrive);
  }

  async function handleScanDrive(driveLetter: string, inModal = false) {
    const driveObj = drives.find((d) => d.driveLetter === driveLetter) ?? scanModalDrive;
    if (inModal && driveObj) {
      setScanModalDrive(driveObj);
      setScanModalStage("scanning");
      setScanErrorDetail(null);
      setAutoVaultCountdown(null);
    }

    setFeedback(null);
    setDismissedAlerts((prev) => prev.filter((d) => d !== driveLetter));
    setScanningDrives((prev) => (prev.includes(driveLetter) ? prev : [...prev, driveLetter]));

    try {
      const result = await invoke<DriveScanResult>("scan_usb_drive", { driveLetter });
      setScanResults((prev) => ({ ...prev, [driveLetter]: result }));

      if (result.status === "Clean") {
        setFeedback({ kind: "success", text: result.message });
        if (inModal) {
          setScanModalStage("clean");
          setAutoVaultCountdown(2);
        }
      } else if (result.status === "ThreatDetected") {
        if (inModal) {
          setScanModalStage("threat");
          setAutoVaultCountdown(null);
        }
      } else {
        setFeedback({ kind: "error", text: result.message });
        if (inModal) {
          setScanErrorDetail(result.message);
          setScanModalStage("error");
        }
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setFeedback({ kind: "error", text: message });
      if (inModal) {
        setScanErrorDetail(message);
        setScanModalStage("error");
      }
    } finally {
      setScanningDrives((prev) => prev.filter((d) => d !== driveLetter));
    }
  }

  async function handleQuarantineThreats(driveLetter: string) {
    setRemediating(true);
    setScanErrorDetail(null);
    try {
      const result = await invoke<DriveScanResult>("remediate_usb_threats", { driveLetter });
      setScanResults((prev) => ({ ...prev, [driveLetter]: result }));
      if (result.status === "Clean") {
        setFeedback({
          kind: "success",
          text: `Detected threat(s) quarantined by Windows Defender. ${result.message}`,
        });
        setScanModalStage("clean");
        setAutoVaultCountdown(2);
      } else if (result.status === "ThreatDetected") {
        setScanModalStage("threat");
      } else {
        setScanErrorDetail(result.message);
        setScanModalStage("error");
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setScanErrorDetail(message);
      setScanModalStage("error");
    } finally {
      setRemediating(false);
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

  function scrollToSection(sectionId: string) {
    const el = document.getElementById(sectionId);
    if (el) {
      el.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  async function handleOpenStudioSite() {
    try {
      await openUrl("https://ashil.space");
    } catch {
      window.open("https://ashil.space", "_blank", "noopener,noreferrer");
    }
  }

  if (showSplash) {
    return (
      <div className="relative flex min-h-screen w-full items-center justify-center overflow-hidden bg-vinyl px-6 text-[#f5ede2]">
        <div className="pointer-events-none fixed inset-0 z-0 transform-gpu overflow-hidden">
          <img src={bgUsbGuard} alt="" className="h-full w-full object-cover" />
          <div className="absolute inset-0 bg-gradient-to-br from-vinyl/45 via-vinyl/35 to-olive/45" />
        </div>
        <div className="relative z-10 flex w-full max-w-md flex-col items-center rounded-3xl border border-patina/75 bg-olive/90 px-8 py-10 text-center shadow-2xl shadow-vinyl/80">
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
    );
  }

  return (
    <div className="relative min-h-screen w-full overflow-x-hidden bg-vinyl text-[#f5ede2]">
      {/* Fixed GPU-composited background layer above base bg-vinyl, below z-10 content */}
      <div className="pointer-events-none fixed inset-0 z-0 transform-gpu overflow-hidden">
        <img src={bgUsbGuard} alt="" className="h-full w-full object-cover" />
        <div className="absolute inset-0 bg-gradient-to-br from-vinyl/35 via-vinyl/20 to-olive/35" />
      </div>
      {/* Main Workspace & Sections */}
      <div className="relative z-10 mx-auto flex w-full max-w-[1440px] flex-col px-5 sm:px-8">
        {/* Page 1: Full-Viewport Intro Hero Page */}
        <section
          id="home"
          className="flex min-h-screen flex-col gap-3.5 py-3.5 sm:py-4"
        >
          {/* Top Navigation Bar */}
          <header className="flex shrink-0 flex-wrap items-center justify-between gap-3 rounded-2xl border border-patina/75 bg-olive/88 px-5 py-2.5 shadow-xl shadow-vinyl/70">
            <div className="flex items-center gap-3">
              <img
                src={logoUsbGuard}
                alt="USB Guard logo"
                className="h-9 w-9 shrink-0 rounded-xl border border-curtain/45 object-cover shadow-md shadow-vinyl/60"
              />
              <div>
                <h1 className="text-base leading-tight font-bold tracking-tight text-[#fff5ea]">
                  USB Guard
                </h1>
                <p className="text-[11px] text-[#9cb2af]">Defender &amp; VeraCrypt</p>
              </div>
            </div>

            <nav className="hidden items-center gap-5 text-[11px] font-semibold tracking-[0.16em] text-[#b7c7c5] uppercase lg:flex">
              <button
                type="button"
                onClick={() => scrollToSection("home")}
                className="text-curtain transition hover:text-[#ffe1be]"
              >
                Home
              </button>
              <button
                type="button"
                onClick={() => scrollToSection("workspace")}
                className="transition hover:text-curtain"
              >
                Workspace
              </button>
              <button
                type="button"
                onClick={() => scrollToSection("features")}
                className="transition hover:text-curtain"
              >
                Features
              </button>
              <button
                type="button"
                onClick={() => scrollToSection("how-to-use")}
                className="transition hover:text-curtain"
              >
                How to Use
              </button>
              <button
                type="button"
                onClick={() => scrollToSection("about")}
                className="transition hover:text-curtain"
              >
                About
              </button>
            </nav>

            <div className="flex flex-wrap items-center justify-end gap-2">
              {activeThreatAlerts.length > 0 && (
                <button
                  type="button"
                  onClick={() => scrollToSection("workspace")}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[#c95b42]/75 bg-[#592118]/90 px-2.5 py-1.5 text-xs font-semibold text-[#ffd8cf] transition hover:bg-[#6e2a1f]"
                >
                  <ShieldX className="h-3.5 w-3.5 text-curtain" />
                  <span>{activeThreatAlerts.length} Threat Alert</span>
                </button>
              )}

              {veraCrypt && (
                <div
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium ${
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

              {privilege && privilege.isElevated ? (
                <div
                  className="inline-flex items-center gap-1.5 rounded-lg border border-patina bg-patina/50 px-2.5 py-1.5 text-xs font-medium text-[#e4f2ee]"
                  title={privilege.message}
                >
                  <ShieldCheck className="h-3.5 w-3.5 text-curtain" />
                  <span>Administrator</span>
                </div>
              ) : (
                privilege && (
                  <button
                    type="button"
                    onClick={() => void handleElevate()}
                    disabled={elevating}
                    title={privilege.message}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-curtain px-3 py-1.5 text-xs font-semibold text-vinyl transition hover:bg-[#ffd4a6] disabled:opacity-50"
                  >
                    <ShieldAlert className="h-3.5 w-3.5" />
                    <span>{elevating ? "Requesting UAC..." : "Relaunch as Admin"}</span>
                  </button>
                )
              )}

              <button
                type="button"
                onClick={() => {
                  const target = activeDriveInfo ?? drives[0] ?? null;
                  if (target) {
                    setAutoVaultCountdown(null);
                    setScanErrorDetail(null);
                    setScanModalDrive(target);
                    const existing = scanResults[target.driveLetter];
                    if (scanningDrives.includes(target.driveLetter)) {
                      setScanModalStage("scanning");
                    } else if (existing?.status === "ThreatDetected") {
                      setScanModalStage("threat");
                    } else {
                      setScanModalStage("prompt");
                    }
                  } else {
                    setFeedback({
                      kind: "info",
                      text: "Insert a USB pendrive to launch the Windows Defender virus scanner.",
                    });
                    scrollToSection("workspace");
                  }
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-curtain/45 bg-mahogany/55 px-3 py-1.5 text-xs font-medium text-curtain transition hover:bg-mahogany"
              >
                <ScanSearch className="h-3.5 w-3.5" />
                <span>Virus Scanner</span>
              </button>

              <button
                type="button"
                onClick={() => void loadEnvironment()}
                disabled={loadingDrives}
                className="inline-flex items-center gap-1.5 rounded-lg border border-patina bg-vinyl/90 px-3 py-1.5 text-xs font-medium text-[#f5ede2] transition hover:border-curtain/60 hover:text-curtain disabled:opacity-50"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loadingDrives ? "animate-spin" : ""}`} />
                <span>Scan Drives</span>
              </button>
            </div>
          </header>

          {/* Hero Intro: Occupies full remaining page height & width cleanly */}
          <div className="grid flex-1 grid-cols-1 items-stretch gap-8 rounded-3xl border border-patina/75 bg-olive/84 p-6 shadow-2xl shadow-vinyl/80 md:grid-cols-12 lg:p-9">
            <div className="flex flex-col justify-between gap-6 md:col-span-6">
              <div className="my-auto flex flex-col items-start gap-5">
                <span className="inline-flex items-center gap-2 rounded-full border border-curtain/35 bg-vinyl/75 px-3.5 py-1 text-[11px] font-semibold tracking-[0.22em] text-curtain uppercase">
                  <span className="inline-block h-1.5 w-1.5 rounded-full bg-curtain" />
                  <span>Windows USB Security Utility</span>
                </span>

                <h2 className="text-4xl leading-[1.08] font-extrabold tracking-tight text-[#fff5ea] sm:text-5xl">
                  Scan Every USB Drive. Lock Private Files Safely.
                </h2>

                <p className="max-w-xl text-base leading-relaxed text-[#c7d5d3] sm:text-[17px]">
                  When you plug in a USB pendrive, USB Guard asks permission to run a real Windows
                  Defender virus scan first, warns you if any malware is detected, and unlocks your
                  PIN-protected VeraCrypt vault.
                </p>

                <div className="flex flex-wrap items-center gap-3.5 pt-2">
                  <button
                    type="button"
                    onClick={() => scrollToSection("workspace")}
                    className="inline-flex items-center gap-2 rounded-xl bg-curtain px-6 py-3 text-sm font-semibold text-vinyl shadow-lg shadow-vinyl/60 transition hover:bg-[#ffd4a6] sm:text-base"
                  >
                    <span>Open USB Workspace</span>
                    <ChevronDown className="h-4 w-4" />
                  </button>

                  <button
                    type="button"
                    onClick={() => scrollToSection("how-to-use")}
                    className="inline-flex items-center gap-2 rounded-xl border border-patina/80 bg-vinyl/80 px-5 py-3 text-sm font-medium text-[#f5ede2] transition hover:border-curtain/60 hover:text-curtain sm:text-base"
                  >
                    <span>How It Works</span>
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-3 gap-3 border-t border-patina/50 pt-5 text-xs">
                <div className="rounded-xl border border-patina/55 bg-vinyl/65 px-3.5 py-2.5">
                  <p className="font-semibold text-curtain">Defender Auto-Scan</p>
                  <p className="mt-0.5 text-[11px] text-[#9cb2af]">Checks drives on plug-in</p>
                </div>
                <div className="rounded-xl border border-patina/55 bg-vinyl/65 px-3.5 py-2.5">
                  <p className="font-semibold text-curtain">AES-256 Vault</p>
                  <p className="mt-0.5 text-[11px] text-[#9cb2af]">PIN-locked VeraCrypt file</p>
                </div>
                <div className="rounded-xl border border-patina/55 bg-vinyl/65 px-3.5 py-2.5">
                  <p className="font-semibold text-curtain">100% Local</p>
                  <p className="mt-0.5 text-[11px] text-[#9cb2af]">C: protected &middot; no cloud</p>
                </div>
              </div>
            </div>

            <div className="flex items-stretch md:col-span-6">
              <div className="flex w-full overflow-hidden rounded-2xl border border-patina/75 bg-vinyl/90 p-2.5 shadow-2xl shadow-vinyl/90">
                <img
                  src={heroUsbGuard}
                  alt="USB Guard malware shield and encrypted vault illustration"
                  className="h-full min-h-[280px] w-full rounded-xl object-cover"
                />
              </div>
            </div>
          </div>

          {/* Bottom Scroll Prompt */}
          <div className="flex shrink-0 justify-center">
            <button
              type="button"
              onClick={() => scrollToSection("workspace")}
              className="inline-flex items-center gap-2 rounded-full border border-patina/60 bg-olive/80 px-4 py-1.5 text-xs text-[#c7d5d3] transition hover:border-curtain/70 hover:text-curtain"
            >
              <ChevronDown className="h-3.5 w-3.5 text-curtain" />
              <span>Scroll down to USB Drives &amp; VeraCrypt Vault Manager</span>
            </button>
          </div>
        </section>

        {/* Page 2: Active USB Workspace */}
        <section
          id="workspace"
          className="scroll-mt-4 flex min-h-screen flex-col justify-between gap-4 py-6"
        >
          <div className="my-auto flex flex-col gap-4">
            {/* Editorial Workspace Header Strip */}
            <div className="flex flex-col justify-between gap-4 px-1 md:flex-row md:items-end">
              <div>
                <p className="inline-flex items-center gap-2 text-[10px] font-semibold tracking-[0.22em] text-curtain uppercase">
                  <span className="inline-block h-1.5 w-1.5 rounded-full bg-curtain" />
                  <span>Windows Defender Virus Scanner &middot; VeraCrypt AES-256</span>
                </p>
                <h2 className="mt-1 text-2xl font-bold tracking-tight text-[#fff5ea] sm:text-[28px]">
                  Protect Every USB Drive Before You Open It
                </h2>
                <p className="mt-1 max-w-2xl text-xs leading-relaxed text-[#b7c7c5]">
                  Prompts to run a real Windows Defender scan when a USB pendrive is plugged in,
                  alerts you on threats, and locks files inside PIN-protected VeraCrypt containers.
                </p>
              </div>

              {/* Compact Studio Telemetry Pills */}
              <div className="grid shrink-0 grid-cols-2 gap-2 sm:grid-cols-4 md:grid-cols-2 lg:grid-cols-4">
                <div className="rounded-xl border border-patina/70 bg-olive/80 px-3 py-2 shadow-md shadow-vinyl/50">
                  <div className="flex items-center gap-1.5 text-[10px] font-semibold tracking-wider text-[#9cb2af] uppercase">
                    <Activity className="h-3 w-3 text-curtain" />
                    <span>Scanner</span>
                  </div>
                  <p className="mt-0.5 text-xs font-semibold text-[#fff5ea]">
                    {scanningDrives.length > 0
                      ? `Scanning (${scanningDrives.length})`
                      : "Ask & Scan Ready"}
                  </p>
                </div>

                <div className="rounded-xl border border-patina/70 bg-olive/80 px-3 py-2 shadow-md shadow-vinyl/50">
                  <div className="flex items-center gap-1.5 text-[10px] font-semibold tracking-wider text-[#9cb2af] uppercase">
                    <Usb className="h-3 w-3 text-curtain" />
                    <span>Volumes</span>
                  </div>
                  <p className="mt-0.5 text-xs font-semibold text-[#fff5ea]">
                    {drives.length} USB &middot; {encryptedDriveCount} Vault
                  </p>
                </div>

                <div className="rounded-xl border border-patina/70 bg-olive/80 px-3 py-2 shadow-md shadow-vinyl/50">
                  <div className="flex items-center gap-1.5 text-[10px] font-semibold tracking-wider text-[#9cb2af] uppercase">
                    <Shield className="h-3 w-3 text-curtain" />
                    <span>Threats</span>
                  </div>
                  <p className="mt-0.5 text-xs font-semibold text-[#fff5ea]">
                    {activeThreatAlerts.length === 0
                      ? "Clean · C: Safe"
                      : `${activeThreatAlerts.length} Alert(s)`}
                  </p>
                </div>

                <div className="rounded-xl border border-patina/70 bg-olive/80 px-3 py-2 shadow-md shadow-vinyl/50">
                  <div className="flex items-center gap-1.5 text-[10px] font-semibold tracking-wider text-[#9cb2af] uppercase">
                    <FolderLock className="h-3 w-3 text-curtain" />
                    <span>Crypto</span>
                  </div>
                  <p className="mt-0.5 text-xs font-semibold text-[#fff5ea]">AES + SHA-512</p>
                </div>
              </div>
            </div>

            {/* Threat Detection Alert Banner(s) */}
            {activeThreatAlerts.map((alert) => (
              <div
                key={alert.driveLetter}
                role="alert"
                className="flex flex-col gap-2 rounded-xl border border-[#c95b42]/70 bg-[#4d1c15]/92 px-4 py-2.5 text-xs sm:text-sm text-[#ffe3dc] shadow-lg shadow-vinyl/70"
              >
                <div className="flex flex-wrap items-start justify-between gap-2.5">
                  <div className="flex items-start gap-2.5">
                    <ShieldX className="mt-0.5 h-4 w-4 shrink-0 text-curtain" />
                    <div>
                      <p className="font-semibold text-[#fff2ee]">
                        Threat Detected on USB Drive {alert.driveLetter} —{" "}
                        {alert.threatType ?? "Malware"}
                        {alert.threatName ? ` (${alert.threatName})` : ""}
                      </p>
                      {alert.affectedPaths.length > 0 ? (
                        <p className="mt-0.5 font-mono text-[11px] text-curtain/90">
                          Affected path{alert.affectedPaths.length > 1 ? "s" : ""}:{" "}
                          {alert.affectedPaths.join(", ")}
                        </p>
                      ) : (
                        <p className="mt-0.5 text-xs text-[#f6cec4]">{alert.message}</p>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => void handleScanDrive(alert.driveLetter, true)}
                      disabled={scanningDrives.includes(alert.driveLetter)}
                      className="inline-flex items-center gap-1 rounded-lg border border-curtain/40 bg-mahogany/70 px-2.5 py-1 text-xs font-medium text-curtain transition hover:bg-mahogany disabled:opacity-50"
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

            {/* VeraCrypt Missing Warning */}
            {veraCrypt && !veraCrypt.installed && (
              <div className="flex items-start gap-2.5 rounded-xl border border-[#c95b42]/50 bg-mahogany/65 px-4 py-2 text-xs text-[#ffe6df]">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-curtain" />
                <div>
                  <span className="font-medium text-curtain">VeraCrypt installation required: </span>
                  <span className="text-[#f2d6c7]">{veraCrypt.message}</span>
                </div>
              </div>
            )}

            {/* Feedback Banner */}
            {feedback && (
              <div
                className={`flex items-start gap-2.5 rounded-xl border px-4 py-2 text-xs sm:text-sm ${
                  feedback.kind === "success"
                    ? "border-curtain/45 bg-patina/60 text-[#f7eee2]"
                    : feedback.kind === "error"
                      ? "border-[#c95b42]/60 bg-[#4d1c15]/85 text-[#ffe3dc]"
                      : "border-patina bg-olive/85 text-[#f5ede2]"
                }`}
              >
                {feedback.kind === "success" ? (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-curtain" />
                ) : (
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-curtain" />
                )}
                <p className="leading-snug">{feedback.text}</p>
              </div>
            )}

            {/* Main 2-Column Workspace Grid */}
            <div className="grid grid-cols-1 items-stretch gap-5 md:grid-cols-12">
              {/* Left Column: Connected USB Drives */}
              <section className="flex h-full flex-col gap-3.5 rounded-2xl border border-patina/75 bg-olive/88 p-5 shadow-2xl shadow-vinyl/70 md:col-span-6">
                <div className="flex min-h-[42px] items-center justify-between border-b border-patina/50 pb-3">
                  <div className="flex items-center gap-2">
                    <HardDrive className="h-4 w-4 text-curtain" />
                    <h3 className="text-sm font-semibold text-[#fff5ea]">Connected USB Drives</h3>
                  </div>
                  <span className="rounded-full border border-patina/80 bg-vinyl/80 px-2.5 py-0.5 text-xs text-curtain">
                    {drives.length} detected
                  </span>
                </div>

                {loadingDrives ? (
                  <div className="flex flex-1 flex-col items-center justify-center rounded-xl border border-dashed border-patina/70 bg-vinyl/50 py-10 text-center">
                    <RefreshCw className="mb-2 h-6 w-6 animate-spin text-curtain" />
                    <p className="text-sm text-[#c7d5d3]">Scanning Windows USB volumes...</p>
                  </div>
                ) : drives.length === 0 ? (
                  <div className="flex flex-1 flex-col justify-between gap-4">
                    <div className="flex flex-1 flex-col items-center justify-center rounded-xl border border-dashed border-patina/70 bg-vinyl/55 px-5 py-6 text-center">
                      <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-2xl border border-patina/70 bg-olive/85 text-curtain">
                        <Usb className="h-5 w-5" />
                      </div>
                      <p className="text-sm font-semibold text-[#f5ede2]">
                        Waiting for Removable USB Drive
                      </p>
                      <p className="mt-1 max-w-xs text-xs leading-relaxed text-[#9cb2af]">
                        Insert any flash drive to run an automatic Defender malware scan and manage
                        its PIN-locked container.
                      </p>
                      <button
                        type="button"
                        onClick={() => void loadEnvironment()}
                        className="mt-4 inline-flex items-center gap-1.5 rounded-lg border border-patina/80 bg-olive/90 px-3 py-1.5 text-xs font-medium text-[#f5ede2] transition hover:border-curtain/60 hover:text-curtain"
                      >
                        <RefreshCw className="h-3.5 w-3.5 text-curtain" />
                        <span>Refresh Drive List</span>
                      </button>
                    </div>

                    <div className="grid grid-cols-3 gap-2 text-center text-[11px] text-[#b7c7c5]">
                      <div className="rounded-lg border border-patina/50 bg-vinyl/65 px-2 py-2">
                        <span className="block font-semibold text-curtain">01. Insert</span>
                        <span>Plug &amp; Play Watch</span>
                      </div>
                      <div className="rounded-lg border border-patina/50 bg-vinyl/65 px-2 py-2">
                        <span className="block font-semibold text-curtain">02. Scan</span>
                        <span>Windows Defender</span>
                      </div>
                      <div className="rounded-lg border border-patina/50 bg-vinyl/65 px-2 py-2">
                        <span className="block font-semibold text-curtain">03. Vault</span>
                        <span>AES-256 Lock</span>
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="flex flex-1 flex-col justify-between gap-3">
                    <ul className="flex max-h-[300px] flex-1 flex-col gap-2.5 overflow-y-auto pr-1">
                      {drives.map((drive) => {
                        const isSelected = drive.driveLetter === selectedDrive;
                        const isScanning = scanningDrives.includes(drive.driveLetter);
                        const scanResult = scanResults[drive.driveLetter];
                        const scanBadgeState = isScanning ? "Scanning" : scanResult?.status;

                        return (
                          <li
                            key={drive.driveLetter}
                            className={`rounded-xl border p-3 transition ${
                              scanResult?.status === "ThreatDetected"
                                ? "border-[#c95b42]/70 bg-[#4d1c15]/55"
                                : isSelected
                                  ? "border-curtain/75 bg-mahogany/30 shadow-md shadow-vinyl/50"
                                  : "border-patina/60 bg-vinyl/70 hover:border-patina"
                            }`}
                          >
                            <div className="flex items-start justify-between gap-2.5">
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
                                <p className="mt-1 text-xs text-[#b7c7c5]">
                                  {drive.model ?? "USB Storage Volume"} · {drive.fileSystem} ·{" "}
                                  {formatBytes(drive.totalBytes)}
                                </p>
                              </button>

                              <div className="flex flex-col items-end gap-1">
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
                              <div className="mt-2 rounded-lg border border-[#c95b42]/50 bg-vinyl/85 px-2.5 py-1.5 text-[11px] text-[#ffd8cf]">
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

                            <div className="mt-2.5 flex items-center justify-between border-t border-patina/40 pt-2 text-[11px] text-[#9cb2af]">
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
                                  onClick={() => void handleStartModalScan(drive)}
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

                    <p className="border-t border-patina/40 pt-2 text-[11px] text-[#9cb2af]">
                      System drive (<span className="font-mono text-curtain">C:</span>) is excluded
                      from all vault creation and dismount operations.
                    </p>
                  </div>
                )}
              </section>

              {/* Right Column: VeraCrypt Vault & PIN Manager */}
              <section className="flex h-full flex-col gap-3.5 rounded-2xl border border-patina/75 bg-olive/88 p-5 shadow-2xl shadow-vinyl/70 md:col-span-6">
                <div className="flex min-h-[42px] flex-wrap items-center justify-between gap-2 border-b border-patina/50 pb-3">
                  <div className="flex items-center gap-2">
                    <KeyRound className="h-4 w-4 text-curtain" />
                    <h3 className="text-sm font-semibold text-[#fff5ea]">VeraCrypt Vault Manager</h3>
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
                    className="flex flex-1 flex-col justify-between gap-3"
                  >
                    <div className="flex flex-col gap-3">
                      <div>
                        <label
                          htmlFor="create-target-drive"
                          className="mb-1 block text-xs font-medium text-[#e4d9cb]"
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
                            className="mb-1 block text-xs font-medium text-[#e4d9cb]"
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
                            className="mb-1 block text-xs font-medium text-[#e4d9cb]"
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

                      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                        <div>
                          <label
                            htmlFor="pin-input"
                            className="mb-1 block text-xs font-medium text-[#e4d9cb]"
                          >
                            Vault PIN / Passphrase
                          </label>
                          <div className="relative">
                            <input
                              id="pin-input"
                              type={showPin ? "text" : "password"}
                              value={pin}
                              onChange={(e) => setPin(e.target.value)}
                              placeholder="6–64 character PIN"
                              autoComplete="new-password"
                              className="w-full rounded-xl border border-patina/80 bg-vinyl/90 py-2 pr-9 pl-3 text-sm text-[#f5ede2] placeholder:text-[#708887] outline-none transition focus:border-curtain"
                            />
                            <button
                              type="button"
                              onClick={() => setShowPin((prev) => !prev)}
                              aria-label={showPin ? "Hide PIN" : "Show PIN"}
                              className="absolute inset-y-0 right-2.5 flex items-center text-[#9cb2af] hover:text-curtain"
                            >
                              {showPin ? (
                                <EyeOff className="h-4 w-4" />
                              ) : (
                                <Eye className="h-4 w-4" />
                              )}
                            </button>
                          </div>
                        </div>

                        <div>
                          <label
                            htmlFor="confirm-pin-input"
                            className="mb-1 block text-xs font-medium text-[#e4d9cb]"
                          >
                            Confirm PIN / Passphrase
                          </label>
                          <input
                            id="confirm-pin-input"
                            type={showPin ? "text" : "password"}
                            value={confirmPin}
                            onChange={(e) => setConfirmPin(e.target.value)}
                            placeholder="Re-enter PIN"
                            autoComplete="new-password"
                            className="w-full rounded-xl border border-patina/80 bg-vinyl/90 px-3 py-2 text-sm text-[#f5ede2] placeholder:text-[#708887] outline-none transition focus:border-curtain"
                          />
                        </div>
                      </div>

                      <div className="rounded-xl border border-patina/60 bg-vinyl/70 px-3.5 py-2.5 text-[11px]">
                        <ul className="grid grid-cols-2 gap-x-3 gap-y-1.5 text-[#b7c7c5]">
                          <li className="flex items-center gap-1.5">
                            <span
                              className={`h-2 w-2 shrink-0 rounded-full ${
                                createChecks.vcReady ? "bg-curtain" : "bg-patina/60"
                              }`}
                            />
                            <span className="truncate">VeraCrypt (AES + SHA-512)</span>
                          </li>
                          <li className="flex items-center gap-1.5">
                            <span
                              className={`h-2 w-2 shrink-0 rounded-full ${
                                createChecks.hasDrive ? "bg-curtain" : "bg-patina/60"
                              }`}
                            />
                            <span className="truncate">USB drive selected</span>
                          </li>
                          <li className="flex items-center gap-1.5">
                            <span
                              className={`h-2 w-2 shrink-0 rounded-full ${
                                createChecks.lengthValid ? "bg-curtain" : "bg-patina/60"
                              }`}
                            />
                            <span className="truncate">6–64 chars (no control)</span>
                          </li>
                          <li className="flex items-center gap-1.5">
                            <span
                              className={`h-2 w-2 shrink-0 rounded-full ${
                                createChecks.matches ? "bg-curtain" : "bg-patina/60"
                              }`}
                            />
                            <span className="truncate">PIN confirmation matches</span>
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
                    className="flex flex-1 flex-col justify-between gap-3"
                  >
                    <div className="flex flex-col gap-3">
                      <div>
                        <label
                          htmlFor="unlock-target-drive"
                          className="mb-1 block text-xs font-medium text-[#e4d9cb]"
                        >
                          USB Drive Containing Vault
                        </label>
                        <select
                          id="unlock-target-drive"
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
                                {drive.driveLetter} — {drive.volumeLabel} ({drive.vaultStatus})
                              </option>
                            ))
                          )}
                        </select>
                        {activeDriveInfo && (
                          <p className="mt-1 text-[11px] text-[#9cb2af]">
                            Vault:{" "}
                            <span className="font-mono text-curtain">
                              {activeDriveInfo.vaultPath}
                            </span>
                          </p>
                        )}
                      </div>

                      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                        <div>
                          <label
                            htmlFor="mount-letter"
                            className="mb-1 block text-xs font-medium text-[#e4d9cb]"
                          >
                            Mount As Drive Letter
                          </label>
                          <select
                            id="mount-letter"
                            value={mountLetter}
                            onChange={(e) => setMountLetter(e.target.value)}
                            disabled={mountLetters.availableLetters.length === 0}
                            className="w-full rounded-xl border border-patina/80 bg-vinyl/90 px-3 py-2 text-sm text-[#f5ede2] outline-none transition focus:border-curtain disabled:opacity-50"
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
                            className="mb-1 block text-xs font-medium text-[#e4d9cb]"
                          >
                            Vault PIN / Passphrase
                          </label>
                          <div className="relative">
                            <input
                              id="unlock-pin-input"
                              type={showPin ? "text" : "password"}
                              value={unlockPin}
                              onChange={(e) => setUnlockPin(e.target.value)}
                              placeholder="Enter vault PIN"
                              autoComplete="current-password"
                              className="w-full rounded-xl border border-patina/80 bg-vinyl/90 py-2 pr-9 pl-3 text-sm text-[#f5ede2] placeholder:text-[#708887] outline-none transition focus:border-curtain"
                            />
                            <button
                              type="button"
                              onClick={() => setShowPin((prev) => !prev)}
                              aria-label={showPin ? "Hide PIN" : "Show PIN"}
                              className="absolute inset-y-0 right-2.5 flex items-center text-[#9cb2af] hover:text-curtain"
                            >
                              {showPin ? (
                                <EyeOff className="h-4 w-4" />
                              ) : (
                                <Eye className="h-4 w-4" />
                              )}
                            </button>
                          </div>
                        </div>
                      </div>

                      <div className="rounded-xl border border-patina/55 bg-vinyl/60 px-3.5 py-2.5 text-xs text-[#b7c7c5]">
                        Mounts the encrypted{" "}
                        <span className="font-mono text-curtain">USBGuardVault.hc</span> container
                        cleanly into Windows File Explorer under{" "}
                        <span className="font-mono text-curtain">{mountLetter || "Z:"}</span>.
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
                      className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-curtain px-4 py-2.5 text-sm font-semibold text-vinyl transition hover:bg-[#ffd4a6] disabled:cursor-not-allowed disabled:bg-patina/40 disabled:text-[#869b99]"
                    >
                      <Unlock className="h-4 w-4" />
                      <span>{submitting ? "Mounting..." : `Unlock & Mount as ${mountLetter}`}</span>
                    </button>
                  </form>
                )}

                {activeTab === "lock" && (
                  <div className="flex flex-1 flex-col justify-between gap-3">
                    <div className="flex flex-col gap-3">
                      <div>
                        <label
                          htmlFor="dismount-letter"
                          className="mb-1 block text-xs font-medium text-[#e4d9cb]"
                        >
                          Mounted Drive Letter to Lock / Dismount
                        </label>
                        <select
                          id="dismount-letter"
                          value={dismountLetter}
                          onChange={(e) => setDismountLetter(e.target.value)}
                          className="w-full rounded-xl border border-patina/80 bg-vinyl/90 px-3 py-2 text-sm text-[#f5ede2] outline-none transition focus:border-curtain"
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

                      <div className="rounded-xl border border-patina/55 bg-vinyl/60 px-3.5 py-2.5 text-xs text-[#b7c7c5]">
                        Always lock and dismount your mounted vault drive before physically unplugging
                        the USB flash drive from Windows.
                      </div>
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

          {/* Minimal Scroll Indicator Strip */}
          <div className="flex flex-wrap items-center justify-center gap-2.5 text-xs">
            <button
              type="button"
              onClick={() => scrollToSection("features")}
              className="inline-flex items-center gap-1.5 rounded-full border border-patina/60 bg-olive/80 px-4 py-1.5 text-[#c7d5d3] transition hover:border-curtain/70 hover:text-curtain"
            >
              <ChevronDown className="h-3.5 w-3.5 text-curtain" />
              <span>Explore Features</span>
            </button>
            <button
              type="button"
              onClick={() => scrollToSection("how-to-use")}
              className="rounded-full border border-patina/60 bg-olive/80 px-4 py-1.5 text-[#c7d5d3] transition hover:border-curtain/70 hover:text-curtain"
            >
              How to Use
            </button>
            <button
              type="button"
              onClick={() => scrollToSection("about")}
              className="rounded-full border border-patina/60 bg-olive/80 px-4 py-1.5 text-[#c7d5d3] transition hover:border-curtain/70 hover:text-curtain"
            >
              AAA isolutions
            </button>
          </div>
        </section>

          {/* Below-the-Fold Pages: Features, How to Use, About */}
        <div className="flex flex-col gap-12 pt-6 pb-10">
          {/* Page 3: Features */}
          <section
            id="features"
            className="scroll-mt-6 rounded-3xl border border-patina/70 bg-olive/90 p-8 shadow-2xl shadow-vinyl/70"
          >
            <div className="mb-7 flex flex-wrap items-end justify-between gap-4 border-b border-patina/50 pb-5">
              <div>
                <p className="inline-flex items-center gap-1.5 text-[11px] font-semibold tracking-[0.22em] text-curtain uppercase">
                  <Sparkles className="h-3.5 w-3.5" />
                  <span>Capabilities</span>
                </p>
                <h2 className="mt-1.5 text-2xl font-semibold tracking-tight text-[#fff5ea]">
                  Features Built Into USB Guard
                </h2>
              </div>
              <p className="max-w-md text-xs leading-relaxed text-[#b7c7c5]">
                Engineered for Windows 10 &amp; 11 (Home and Pro) combining real-time Defender
                threat scanning with portable VeraCrypt vault encryption.
              </p>
            </div>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
              <article className="rounded-2xl border border-patina/60 bg-vinyl/75 p-5 transition hover:border-curtain/50">
                <div className="mb-3 inline-flex h-10 w-10 items-center justify-center rounded-xl border border-curtain/35 bg-mahogany/45 text-curtain">
                  <ScanSearch className="h-5 w-5" />
                </div>
                <h3 className="text-sm font-semibold text-[#fff5ea]">
                  Prompted USB Virus Scanner
                </h3>
                <p className="mt-1.5 text-xs leading-relaxed text-[#b7c7c5]">
                  Detects newly inserted pendrives, asks your confirmation to run a real Windows
                  Defender (<span className="font-mono text-curtain">MpCmdRun.exe</span>) scan, and
                  takes you cleanly to your vault once clear.
                </p>
              </article>

              <article className="rounded-2xl border border-patina/60 bg-vinyl/75 p-5 transition hover:border-curtain/50">
                <div className="mb-3 inline-flex h-10 w-10 items-center justify-center rounded-xl border border-curtain/35 bg-mahogany/45 text-curtain">
                  <ShieldX className="h-5 w-5" />
                </div>
                <h3 className="text-sm font-semibold text-[#fff5ea]">
                  Threat Type &amp; Path Alerts
                </h3>
                <p className="mt-1.5 text-xs leading-relaxed text-[#b7c7c5]">
                  Classifies detected Trojans, Worms, Spyware, and suspicious scripts/autoruns,
                  surfaces affected file paths in an instant alert banner, and supports one-click
                  re-scans.
                </p>
              </article>

              <article className="rounded-2xl border border-patina/60 bg-vinyl/75 p-5 transition hover:border-curtain/50">
                <div className="mb-3 inline-flex h-10 w-10 items-center justify-center rounded-xl border border-curtain/35 bg-mahogany/45 text-curtain">
                  <FolderLock className="h-5 w-5" />
                </div>
                <h3 className="text-sm font-semibold text-[#fff5ea]">
                  VeraCrypt Encrypted Vaults
                </h3>
                <p className="mt-1.5 text-xs leading-relaxed text-[#b7c7c5]">
                  Creates PIN-protected <span className="font-mono text-curtain">USBGuardVault.hc</span>{" "}
                  containers using AES encryption and SHA-512 hashing with NTFS, FAT, or ExFAT
                  formatting.
                </p>
              </article>

              <article className="rounded-2xl border border-patina/60 bg-vinyl/75 p-5 transition hover:border-curtain/50">
                <div className="mb-3 inline-flex h-10 w-10 items-center justify-center rounded-xl border border-curtain/35 bg-mahogany/45 text-curtain">
                  <Unlock className="h-5 w-5" />
                </div>
                <h3 className="text-sm font-semibold text-[#fff5ea]">
                  PIN Unlock &amp; Safe Dismount
                </h3>
                <p className="mt-1.5 text-xs leading-relaxed text-[#b7c7c5]">
                  Mounts your encrypted USB container to any free drive letter using your PIN, and
                  safely locks/dismounts the volume with automatic forced-dismount fallback if busy.
                </p>
              </article>

              <article className="rounded-2xl border border-patina/60 bg-vinyl/75 p-5 transition hover:border-curtain/50">
                <div className="mb-3 inline-flex h-10 w-10 items-center justify-center rounded-xl border border-curtain/35 bg-mahogany/45 text-curtain">
                  <ShieldCheck className="h-5 w-5" />
                </div>
                <h3 className="text-sm font-semibold text-[#fff5ea]">
                  UAC Elevation &amp; C: Guardrail
                </h3>
                <p className="mt-1.5 text-xs leading-relaxed text-[#b7c7c5]">
                  Requests Windows Administrator privileges cleanly via UAC and strictly blocks any
                  operation targeting the primary Windows system drive (C:) or read-only volumes.
                </p>
              </article>

              <article className="rounded-2xl border border-patina/60 bg-vinyl/75 p-5 transition hover:border-curtain/50">
                <div className="mb-3 inline-flex h-10 w-10 items-center justify-center rounded-xl border border-curtain/35 bg-mahogany/45 text-curtain">
                  <Cpu className="h-5 w-5" />
                </div>
                <h3 className="text-sm font-semibold text-[#fff5ea]">
                  Native Rust &amp; Zero Telemetry
                </h3>
                <p className="mt-1.5 text-xs leading-relaxed text-[#b7c7c5]">
                  Built with Tauri v2, Rust Win32 SetupAPI, and WMI queries. Your PINs are redacted
                  from error output and never leave your machine.
                </p>
              </article>
            </div>
          </section>

          {/* Page 4: How to Use */}
          <section
            id="how-to-use"
            className="scroll-mt-6 rounded-3xl border border-patina/70 bg-olive/90 p-8 shadow-2xl shadow-vinyl/70"
          >
            <div className="mb-7 flex flex-wrap items-end justify-between gap-4 border-b border-patina/50 pb-5">
              <div>
                <p className="inline-flex items-center gap-1.5 text-[11px] font-semibold tracking-[0.22em] text-curtain uppercase">
                  <BookOpen className="h-3.5 w-3.5" />
                  <span>Quick Guide</span>
                </p>
                <h2 className="mt-1.5 text-2xl font-semibold tracking-tight text-[#fff5ea]">
                  How to Use USB Guard
                </h2>
              </div>
              <p className="max-w-md text-xs leading-relaxed text-[#b7c7c5]">
                Follow these four steps to scan any inserted USB drive for malware and lock your
                files inside a PIN-protected VeraCrypt vault.
              </p>
            </div>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <div className="flex gap-4 rounded-2xl border border-patina/60 bg-vinyl/75 p-5">
                <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-curtain/40 bg-mahogany/50 font-mono text-sm font-bold text-curtain">
                  01
                </span>
                <div>
                  <h3 className="text-sm font-semibold text-[#fff5ea]">
                    Launch with Administrator Rights
                  </h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-[#b7c7c5]">
                    Open the compiled <span className="font-mono text-curtain">usb-guard.exe</span>{" "}
                    (which prompts UAC automatically) or click{" "}
                    <span className="font-semibold text-curtain">Relaunch as Administrator</span>{" "}
                    in dev mode. Ensure VeraCrypt is installed so the header reads{" "}
                    <span className="font-semibold text-curtain">VeraCrypt Ready</span>.
                  </p>
                </div>
              </div>

              <div className="flex gap-4 rounded-2xl border border-patina/60 bg-vinyl/75 p-5">
                <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-curtain/40 bg-mahogany/50 font-mono text-sm font-bold text-curtain">
                  02
                </span>
                <div>
                  <h3 className="text-sm font-semibold text-[#fff5ea]">
                    Insert USB &amp; Confirm Virus Scan
                  </h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-[#b7c7c5]">
                    Plug in your pendrive and choose{" "}
                    <span className="font-semibold text-curtain">Yes, Scan USB Now</span> when
                    prompted. If clean, you advance straight to your vault; if a virus is found,
                    infected paths are shown with quarantine controls.
                  </p>
                </div>
              </div>

              <div className="flex gap-4 rounded-2xl border border-patina/60 bg-vinyl/75 p-5">
                <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-curtain/40 bg-mahogany/50 font-mono text-sm font-bold text-curtain">
                  03
                </span>
                <div>
                  <h3 className="text-sm font-semibold text-[#fff5ea]">
                    Create Encrypted Vault with PIN
                  </h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-[#b7c7c5]">
                    In <span className="font-semibold text-curtain">Create Vault</span>, choose your
                    USB drive, container size (keep under 4G on FAT32 drives), filesystem, and a
                    6–64 character PIN, then click{" "}
                    <span className="font-semibold text-curtain">Create Encrypted Vault</span>.
                  </p>
                </div>
              </div>

              <div className="flex gap-4 rounded-2xl border border-patina/60 bg-vinyl/75 p-5">
                <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-curtain/40 bg-mahogany/50 font-mono text-sm font-bold text-curtain">
                  04
                </span>
                <div>
                  <h3 className="text-sm font-semibold text-[#fff5ea]">
                    Unlock to Access, Lock Before Unplugging
                  </h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-[#b7c7c5]">
                    Switch to <span className="font-semibold text-curtain">Unlock</span>, select an
                    unused drive letter (e.g., <span className="font-mono text-curtain">Z:</span>),
                    and enter your PIN to mount your private drive. When finished, open{" "}
                    <span className="font-semibold text-curtain">Lock</span> and click{" "}
                    <span className="font-semibold text-curtain">Lock &amp; Dismount</span>.
                  </p>
                </div>
              </div>
            </div>
          </section>

          {/* Page 5: AAA isolutions Studio Card & Footer */}
          <section id="about" className="scroll-mt-6 flex flex-col gap-10 pb-4">
            <div className="grid grid-cols-1 items-center gap-8 rounded-3xl border border-patina/70 bg-olive/92 p-8 shadow-2xl shadow-vinyl/80 md:grid-cols-12 md:p-10">
              <div className="flex flex-col items-start gap-4 md:col-span-7">
                <p className="text-[11px] font-medium tracking-[0.24em] text-[#9cb2af] uppercase">
                  Conceived &amp; Engineered By
                </p>

                <button
                  type="button"
                  onClick={() => void handleOpenStudioSite()}
                  className="group inline-flex items-baseline gap-2.5 text-left transition hover:opacity-95"
                  title="Visit ashil.space"
                >
                  <span className="text-3xl font-extrabold tracking-tight text-[#fff5ea] sm:text-4xl">
                    AAA isolutions
                  </span>
                  <span className="inline-block h-2 w-2 rounded-xs bg-curtain transition group-hover:scale-110" />
                  <ArrowUpRight className="h-4 w-4 text-[#9cb2af] transition group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:text-curtain" />
                </button>

                <p className="max-w-lg text-sm leading-relaxed text-[#b7c7c5]">
                  A modern digital engineering and product studio dedicated to crafting purposeful
                  software, high-performance desktop experiences, and minimalist security utilities.
                </p>

                <div className="mt-1 flex flex-wrap items-center gap-2.5">
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-patina/80 bg-vinyl/80 px-3 py-1 text-xs text-[#d6e0de]">
                    <Check className="h-3.5 w-3.5 text-curtain" />
                    <span>Independent Utility</span>
                  </span>
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-patina/80 bg-vinyl/80 px-3 py-1 text-xs text-[#d6e0de]">
                    <Check className="h-3.5 w-3.5 text-curtain" />
                    <span>Zero Third-Party Trackers</span>
                  </span>
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-patina/80 bg-vinyl/80 px-3 py-1 text-xs text-[#d6e0de]">
                    <Check className="h-3.5 w-3.5 text-curtain" />
                    <span>Free &amp; Local</span>
                  </span>
                </div>
              </div>

              <div className="flex flex-col justify-center border-t border-patina/60 pt-6 md:col-span-5 md:border-t-0 md:border-l md:pt-0 md:pl-8">
                <blockquote className="text-lg leading-relaxed font-medium text-[#fff5ea] italic sm:text-xl">
                  &ldquo;Good design isn&apos;t about how much you can add, but how gracefully the
                  tool gets out of your way.&rdquo;
                </blockquote>
                <div className="mt-5 flex items-center gap-2 text-[10px] font-semibold tracking-[0.22em] text-[#9cb2af] uppercase">
                  <span className="inline-block h-1.5 w-1.5 rounded-full bg-curtain" />
                  <span>AAA isolutions Product Philosophy</span>
                </div>
              </div>
            </div>

            {/* Footer */}
            <footer className="border-t border-patina/50 pt-7">
              <div className="flex flex-wrap items-center justify-between gap-6">
                <div className="flex items-start gap-3">
                  <img
                    src={logoUsbGuard}
                    alt="USB Guard logo"
                    className="h-9 w-9 rounded-lg border border-curtain/40 object-cover"
                  />
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-bold tracking-tight text-[#fff5ea]">
                        USB Guard
                      </span>
                    </div>
                    <p className="mt-0.5 text-xs text-[#9cb2af]">
                      A minimalist, privacy-first USB security utility engineered by{" "}
                      <button
                        type="button"
                        onClick={() => void handleOpenStudioSite()}
                        className="font-semibold text-curtain underline-offset-4 hover:underline"
                      >
                        AAA isolutions
                      </button>
                      .
                    </p>
                  </div>
                </div>

                <nav className="flex flex-wrap items-center gap-5 text-[11px] font-medium tracking-[0.16em] text-[#9cb2af] uppercase">
                  <button
                    type="button"
                    onClick={() => scrollToSection("home")}
                    className="transition hover:text-curtain"
                  >
                    Home
                  </button>
                  <button
                    type="button"
                    onClick={() => scrollToSection("workspace")}
                    className="transition hover:text-curtain"
                  >
                    Workspace
                  </button>
                  <button
                    type="button"
                    onClick={() => scrollToSection("features")}
                    className="transition hover:text-curtain"
                  >
                    Features
                  </button>
                  <button
                    type="button"
                    onClick={() => scrollToSection("how-to-use")}
                    className="transition hover:text-curtain"
                  >
                    How to Use
                  </button>
                  <button
                    type="button"
                    onClick={() => scrollToSection("about")}
                    className="transition hover:text-curtain"
                  >
                    About
                  </button>
                  <span className="text-patina">/</span>
                  <span className="text-[#b7c7c5]">Local-Only</span>
                </nav>

                <button
                  type="button"
                  onClick={() => window.scrollTo({ top: 0, behavior: "smooth" })}
                  className="inline-flex items-center gap-1.5 rounded-full border border-patina/80 bg-olive/80 px-4 py-2 text-[11px] font-semibold tracking-[0.16em] text-[#f5ede2] uppercase transition hover:border-curtain/70 hover:text-curtain"
                >
                  <span>Back to Top</span>
                  <ArrowUp className="h-3.5 w-3.5 text-curtain" />
                </button>
              </div>

              <div className="mt-6 flex flex-wrap items-center justify-between gap-3 border-t border-patina/40 pt-4 text-[10px] tracking-[0.14em] text-[#849997] uppercase">
                <p>
                  &copy; 2026 USB Guard. Conceived &amp; Powered by{" "}
                  <button
                    type="button"
                    onClick={() => void handleOpenStudioSite()}
                    className="font-semibold text-[#d6e0de] transition hover:text-curtain"
                  >
                    AAA isolutions
                  </button>
                  .
                </p>
                <p>AES + SHA-512 &middot; Windows Defender &middot; Zero Telemetry</p>
              </div>
            </footer>
          </section>
        </div>
      </div>
      {/* Interactive USB Pendrive Virus Scanner Modal */}
      {scanModalDrive && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="usb-scanner-modal-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-vinyl/85 p-4"
        >
          <div className="relative w-full max-w-lg rounded-3xl border border-patina/80 bg-olive p-6 text-[#f5ede2] shadow-2xl shadow-vinyl/95 sm:p-7">
            {/* Close X allowed outside active remediation */}
            {scanModalStage !== "scanning" && !remediating && (
              <button
                type="button"
                onClick={() => void handleSkipToVault(scanModalDrive)}
                aria-label="Close scanner dialog"
                className="absolute top-4 right-4 rounded-lg border border-patina/60 bg-vinyl/80 p-1.5 text-[#b7c7c5] transition hover:border-curtain/60 hover:text-curtain"
              >
                <X className="h-4 w-4" />
              </button>
            )}

            {/* Selected Drive Pill Header */}
            <div className="mb-4 inline-flex items-center gap-2 rounded-full border border-patina/70 bg-vinyl/80 px-3 py-1 text-xs">
              <Usb className="h-3.5 w-3.5 text-curtain" />
              <span className="font-mono font-semibold text-curtain">
                {scanModalDrive.driveLetter}
              </span>
              <span className="text-[#d6e0de]">{scanModalDrive.volumeLabel}</span>
              <span className="text-[#849997]">&middot;</span>
              <span className="text-[#9cb2af]">
                {scanModalDrive.fileSystem} ({formatBytes(scanModalDrive.freeBytes)} free)
              </span>
            </div>

            {scanModalStage === "prompt" && (
              <div className="flex flex-col gap-4">
                <div className="flex items-start gap-3.5">
                  <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl border border-curtain/40 bg-mahogany/55 text-curtain">
                    <ScanSearch className="h-6 w-6" />
                  </div>
                  <div>
                    <h2
                      id="usb-scanner-modal-title"
                      className="text-lg font-bold tracking-tight text-[#fff5ea]"
                    >
                      Pendrive Inserted — Scan for Viruses?
                    </h2>
                    <p className="mt-1 text-xs leading-relaxed text-[#c7d5d3] sm:text-sm">
                      Would you like USB Guard to run a real Windows Defender malware scan on{" "}
                      <span className="font-mono font-semibold text-curtain">
                        {scanModalDrive.driveLetter}\
                      </span>{" "}
                      before taking you to your VeraCrypt vault?
                    </p>
                  </div>
                </div>

                <div className="rounded-xl border border-patina/60 bg-vinyl/70 px-4 py-3 text-xs text-[#b7c7c5]">
                  Runs <span className="font-mono text-curtain">MpCmdRun.exe</span> deep custom
                  scan across all files and folders on this USB drive without modifying files unless
                  you choose to quarantine threats.
                </div>

                <div className="flex flex-wrap items-center justify-end gap-2.5 pt-1">
                  <button
                    type="button"
                    onClick={() => void handleSkipToVault(scanModalDrive)}
                    className="rounded-xl border border-patina/80 bg-vinyl/90 px-4 py-2.5 text-xs font-medium text-[#d6e0de] transition hover:border-curtain/60 hover:text-curtain sm:text-sm"
                  >
                    No, Go to Vault
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleStartModalScan(scanModalDrive)}
                    className="inline-flex items-center gap-2 rounded-xl bg-curtain px-5 py-2.5 text-xs font-semibold text-vinyl transition hover:bg-[#ffd4a6] sm:text-sm"
                  >
                    <ScanSearch className="h-4 w-4" />
                    <span>Yes, Scan USB Now</span>
                  </button>
                </div>
              </div>
            )}

            {scanModalStage === "scanning" && (
              <div className="flex flex-col gap-4">
                <div className="flex items-start gap-3.5">
                  <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl border border-curtain/45 bg-mahogany/55 text-curtain">
                    <RefreshCw className="h-6 w-6 animate-spin" />
                  </div>
                  <div className="flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <h2
                        id="usb-scanner-modal-title"
                        className="text-lg font-bold tracking-tight text-[#fff5ea]"
                      >
                        Scanning USB Drive for Viruses...
                      </h2>
                      <span className="rounded-md border border-patina/70 bg-vinyl/85 px-2 py-0.5 font-mono text-xs font-semibold text-curtain">
                        {scanElapsedSec}s
                      </span>
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-[#c7d5d3]">
                      Windows Defender (<span className="font-mono text-curtain">MpCmdRun.exe</span>
                      ) is scanning files, folders, and archives on{" "}
                      <span className="font-mono text-curtain">{scanModalDrive.driveLetter}\</span>.
                    </p>
                  </div>
                </div>

                <div className="h-2 w-full overflow-hidden rounded-full border border-patina/60 bg-vinyl/90">
                  <div className="h-full w-2/3 animate-pulse rounded-full bg-gradient-to-r from-mahogany via-curtain to-[#ffe1be]" />
                </div>

                <div className="grid grid-cols-1 gap-2 rounded-xl border border-patina/55 bg-vinyl/70 px-4 py-3 text-xs text-[#b7c7c5]">
                  <p className="flex items-center gap-2">
                    <Check className="h-3.5 w-3.5 text-curtain" />
                    <span>USB drive mounted and locked onto {scanModalDrive.driveLetter}</span>
                  </p>
                  <p className="flex items-center gap-2">
                    <RefreshCw className="h-3.5 w-3.5 animate-spin text-curtain" />
                    <span>Inspecting files for Trojans, Worms, Spyware &amp; Autorun scripts...</span>
                  </p>
                </div>
              </div>
            )}

            {scanModalStage === "clean" && (
              <div className="flex flex-col gap-4">
                {(() => {
                  const res = scanResults[scanModalDrive.driveLetter];
                  return (
                    <>
                      <div className="flex items-start gap-3.5">
                        <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl border border-patina bg-patina/55 text-curtain">
                          <ShieldCheck className="h-6 w-6" />
                        </div>
                        <div>
                          <h2
                            id="usb-scanner-modal-title"
                            className="text-lg font-bold tracking-tight text-[#fff5ea]"
                          >
                            No Viruses Found — USB Is Clean
                          </h2>
                          <p className="mt-1 text-xs leading-relaxed text-[#c7d5d3] sm:text-sm">
                            Windows Defender checked{" "}
                            <span className="font-semibold text-curtain">
                              {res?.scannedFiles ?? 0} file{(res?.scannedFiles ?? 0) === 1 ? "" : "s"}
                            </span>{" "}
                            in{" "}
                            <span className="font-mono text-curtain">
                              {((res?.durationMs ?? 0) / 1000).toFixed(1)}s
                            </span>{" "}
                            and confirmed {scanModalDrive.driveLetter} is safe.
                          </p>
                        </div>
                      </div>

                      <div className="flex items-center justify-between rounded-xl border border-patina/60 bg-vinyl/75 px-4 py-2.5 text-xs text-[#b7c7c5]">
                        <span>
                          {autoVaultCountdown !== null && autoVaultCountdown > 0
                            ? `Opening your USB Vault in ${autoVaultCountdown}s...`
                            : "Ready to manage or unlock your VeraCrypt vault."}
                        </span>
                        <span className="font-semibold text-curtain">Clean</span>
                      </div>

                      <div className="flex flex-wrap items-center justify-end gap-2.5 pt-1">
                        {autoVaultCountdown !== null && (
                          <button
                            type="button"
                            onClick={() => setAutoVaultCountdown(null)}
                            className="rounded-xl border border-patina/70 bg-vinyl/90 px-4 py-2 text-xs font-medium text-[#b7c7c5] transition hover:text-curtain"
                          >
                            Stay Here
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => navigateToVaultWorkspace(scanModalDrive)}
                          className="inline-flex items-center gap-2 rounded-xl bg-curtain px-5 py-2.5 text-xs font-semibold text-vinyl transition hover:bg-[#ffd4a6] sm:text-sm"
                        >
                          <FolderLock className="h-4 w-4" />
                          <span>Go to Vault Now</span>
                        </button>
                      </div>
                    </>
                  );
                })()}
              </div>
            )}

            {scanModalStage === "threat" && (
              <div className="flex flex-col gap-4">
                {(() => {
                  const res = scanResults[scanModalDrive.driveLetter];
                  return (
                    <>
                      <div className="flex items-start gap-3.5">
                        <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl border border-[#c95b42]/75 bg-[#592118] text-curtain">
                          <ShieldX className="h-6 w-6" />
                        </div>
                        <div>
                          <p className="text-[10px] font-bold tracking-[0.2em] text-[#ffb9a8] uppercase">
                            Warning &middot; Malware Detected
                          </p>
                          <h2
                            id="usb-scanner-modal-title"
                            className="mt-0.5 text-lg font-bold tracking-tight text-[#fff2ee]"
                          >
                            Virus Found on USB Drive {scanModalDrive.driveLetter}
                          </h2>
                          <p className="mt-1 text-xs leading-relaxed text-[#ffd8cf]">
                            Detected{" "}
                            <span className="font-semibold text-curtain">
                              {res?.threatType ?? "Malware"}
                            </span>
                            {res?.threatName ? ` (${res.threatName})` : ""}. Do not open infected
                            files from this pendrive.
                          </p>
                        </div>
                      </div>

                      <div className="max-h-40 overflow-y-auto rounded-xl border border-[#c95b42]/60 bg-[#3a150f] p-3 text-xs text-[#ffe3dc]">
                        {res && res.detections.length > 0 ? (
                          <ul className="space-y-2">
                            {res.detections.map((det, idx) => (
                              <li
                                key={`${det.threatName}-${idx}`}
                                className="border-b border-[#c95b42]/30 pb-2 last:border-b-0 last:pb-0"
                              >
                                <p className="font-semibold text-curtain">
                                  {det.threatName} ({det.threatType})
                                </p>
                                {det.affectedPaths.length > 0 && (
                                  <p className="mt-0.5 font-mono text-[11px] break-all text-[#ffd8cf]">
                                    {det.affectedPaths.join(", ")}
                                  </p>
                                )}
                              </li>
                            ))}
                          </ul>
                        ) : (
                          <p>{res?.message}</p>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
                        <button
                          type="button"
                          onClick={() => navigateToVaultWorkspace(scanModalDrive)}
                          disabled={remediating}
                          className="rounded-xl border border-patina/80 bg-vinyl/90 px-3.5 py-2 text-xs font-medium text-[#d6e0de] transition hover:border-curtain/60 hover:text-curtain disabled:opacity-50"
                        >
                          Go to Vault Anyway
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleStartModalScan(scanModalDrive)}
                          disabled={remediating}
                          className="inline-flex items-center gap-1.5 rounded-xl border border-curtain/45 bg-mahogany/70 px-3.5 py-2 text-xs font-medium text-curtain transition hover:bg-mahogany disabled:opacity-50"
                        >
                          <ScanSearch className="h-3.5 w-3.5" />
                          <span>Re-scan</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleQuarantineThreats(scanModalDrive.driveLetter)}
                          disabled={remediating}
                          className="inline-flex items-center gap-1.5 rounded-xl bg-curtain px-4 py-2 text-xs font-semibold text-vinyl transition hover:bg-[#ffd4a6] disabled:opacity-50"
                        >
                          <ShieldCheck className="h-4 w-4" />
                          <span>
                            {remediating ? "Quarantining..." : "Quarantine Threats (Defender)"}
                          </span>
                        </button>
                      </div>
                    </>
                  );
                })()}
              </div>
            )}

            {scanModalStage === "error" && (
              <div className="flex flex-col gap-4">
                <div className="flex items-start gap-3.5">
                  <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl border border-curtain/45 bg-mahogany/60 text-curtain">
                    <AlertTriangle className="h-6 w-6" />
                  </div>
                  <div>
                    <h2
                      id="usb-scanner-modal-title"
                      className="text-lg font-bold tracking-tight text-[#fff5ea]"
                    >
                      Virus Scan Could Not Complete
                    </h2>
                    <p className="mt-1 text-xs leading-relaxed text-[#f2d6c7]">
                      {scanErrorDetail ?? "Windows Defender reported an error while scanning this drive."}
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-end gap-2.5 pt-1">
                  <button
                    type="button"
                    onClick={() => navigateToVaultWorkspace(scanModalDrive)}
                    className="rounded-xl border border-patina/80 bg-vinyl/90 px-4 py-2 text-xs font-medium text-[#d6e0de] transition hover:border-curtain/60 hover:text-curtain"
                  >
                    Continue to Vault
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleStartModalScan(scanModalDrive)}
                    className="inline-flex items-center gap-1.5 rounded-xl bg-curtain px-4 py-2 text-xs font-semibold text-vinyl transition hover:bg-[#ffd4a6]"
                  >
                    <RefreshCw className="h-3.5 w-3.5" />
                    <span>Retry Virus Scan</span>
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
