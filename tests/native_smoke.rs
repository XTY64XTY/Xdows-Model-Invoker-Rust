use std::env;
use std::path::Path;
use std::sync::Mutex;
use xdows_model_invoker::{
    ModelInvoker, ModelLibrary, ModelMode, NativeStatus, ScanVerdict, Thresholds,
};

// The tests share both the extracted model directory and native threshold settings.
static NATIVE_RUNTIME: Mutex<()> = Mutex::new(());

#[test]
#[ignore = "requires XDOWS_NATIVE_DLL, XDOWS_MODEL_DIR, and XDOWS_SAMPLE_FILE"]
fn scans_with_all_model_modes() {
    let _guard = NATIVE_RUNTIME.lock().unwrap();
    let dll = env::var_os("XDOWS_NATIVE_DLL").expect("XDOWS_NATIVE_DLL is required");
    let model_directory = env::var_os("XDOWS_MODEL_DIR").expect("XDOWS_MODEL_DIR is required");
    let sample = env::var_os("XDOWS_SAMPLE_FILE").expect("XDOWS_SAMPLE_FILE is required");

    let library = ModelLibrary::load(dll).expect("load native library");
    for mode in [ModelMode::Flash, ModelMode::Pro, ModelMode::Adaptive] {
        let invoker = ModelInvoker::initialize(&library, mode, Some(Path::new(&model_directory)))
            .unwrap_or_else(|error| panic!("initialize {mode}: {error}"));
        let result = invoker
            .scan_file(Path::new(&sample))
            .unwrap_or_else(|error| panic!("scan with {mode}: {error}"));
        assert!(
            (0.0..=100.0).contains(&result.probability),
            "{mode}: probability {} is out of range",
            result.probability
        );

        // The three-tier verdict and the legacy boolean view must stay in step:
        // a non-Clean verdict is always reported as a threat, and a detection
        // name is never empty when one is produced.
        assert_eq!(
            result.is_threat,
            result.verdict != ScanVerdict::Clean,
            "{mode}: is_threat and verdict disagree"
        );
        if result.verdict != ScanVerdict::Clean {
            assert!(
                result.is_threat,
                "{mode}: a non-Clean verdict must be reported as a threat"
            );
        }
        if let Some(name) = result.detection_name.as_deref() {
            assert!(
                !name.is_empty(),
                "{mode}: an empty detection name was returned"
            );
        }
    }
}

#[test]
#[ignore = "requires XDOWS_NATIVE_DLL and XDOWS_MODEL_DIR"]
fn predicts_feature_vectors_and_reports_thresholds() {
    let _guard = NATIVE_RUNTIME.lock().unwrap();
    let dll = env::var_os("XDOWS_NATIVE_DLL").expect("XDOWS_NATIVE_DLL is required");
    let model_directory = env::var_os("XDOWS_MODEL_DIR").expect("XDOWS_MODEL_DIR is required");
    let model_directory = Path::new(&model_directory);

    let library = ModelLibrary::load(dll).expect("load native library");

    for (mode, feature_count) in [
        (ModelMode::Flash, 128),
        (ModelMode::Pro, 5203),
        (ModelMode::Pro, 5),
    ] {
        let invoker = ModelInvoker::initialize(&library, mode, Some(model_directory))
            .unwrap_or_else(|error| panic!("initialize {mode}: {error}"));

        let result = invoker
            .predict(&vec![0.0f32; feature_count])
            .unwrap_or_else(|error| panic!("predict with {mode}: {error}"));
        assert!(
            (0.0..=100.0).contains(&result.probability),
            "{mode}: probability {} is out of range",
            result.probability
        );
        // Feature-vector prediction never produces a detection name.
        assert!(
            result.detection_name.is_none(),
            "{mode}: prediction produced a detection name"
        );

        let thresholds = invoker
            .thresholds()
            .unwrap_or_else(|error| panic!("thresholds for {mode}: {error}"));
        assert!(
            thresholds.auto_selection,
            "{mode}: manifest selection should default to on"
        );
        assert_eq!(thresholds.fixed_flash, 96.0);
        assert_eq!(thresholds.fixed_pro, 94.0);
    }

    let invoker = ModelInvoker::flash(&library, Some(model_directory)).expect("initialize Flash");
    let pro = ModelInvoker::pro(&library, Some(model_directory)).expect("initialize Pro");

    for (session, count) in [(&invoker, 66), (&pro, 5141), (&pro, 4)] {
        let error = session
            .predict(&vec![0.0; count])
            .expect_err("legacy dimension accepted");
        assert_eq!(error.native_status(), Some(NativeStatus::InvalidArgument));
    }

    // Adaptive has no feature-vector entry point, mirroring the managed API.
    let adaptive = ModelInvoker::initialize(&library, ModelMode::Adaptive, Some(model_directory))
        .expect("initialize Adaptive");
    let error = adaptive
        .predict(&[0.0f32; 128])
        .expect_err("Adaptive prediction must be rejected");
    assert_eq!(error.native_status(), Some(NativeStatus::InvalidArgument));

    // A non-PE file is reported as unsupported rather than as a clean verdict,
    // so a scan loop can tell "not a threat" apart from "infrastructure broke".
    let not_pe = env::temp_dir().join("xdows-not-pe-probe.txt");
    std::fs::write(&not_pe, b"not a portable executable").expect("write probe file");
    let error = invoker
        .scan_file(&not_pe)
        .expect_err("a non-PE file must not produce a clean verdict");
    assert!(
        error.is_unsupported_file(),
        "expected an unsupported-file error, got: {error}"
    );
    assert_eq!(error.native_status(), Some(NativeStatus::UnsupportedFile));
    let _ = std::fs::remove_file(&not_pe);
}

#[test]
#[ignore = "requires XDOWS_NATIVE_DLL and XDOWS_MODEL_DIR"]
fn threshold_configuration_applies_only_to_new_sessions() {
    let _guard = NATIVE_RUNTIME.lock().unwrap();
    let library = ModelLibrary::load(env::var_os("XDOWS_NATIVE_DLL").unwrap()).unwrap();
    let directory = env::var_os("XDOWS_MODEL_DIR").unwrap();
    let adaptive = || ModelInvoker::adaptive(&library, Some(Path::new(&directory))).unwrap();
    let original = adaptive();
    let defaults = original.thresholds().unwrap();
    assert!((defaults.recommended_flash - 89.90777).abs() < 0.0001);
    assert!((defaults.recommended_pro - 53.800346).abs() < 0.0001);

    library
        .configure_thresholds(&Thresholds {
            fixed_flash: 97.0,
            fixed_pro: 95.0,
            auto_selection: false,
            ..Thresholds::default()
        })
        .unwrap();
    let manual = adaptive();
    library.set_auto_threshold_selection(true).unwrap();
    let automatic = adaptive();
    library
        .configure_thresholds(&Thresholds::default())
        .unwrap();

    assert_eq!(original.thresholds().unwrap(), defaults);
    assert_eq!(
        manual.thresholds().unwrap(),
        Thresholds {
            fixed_flash: 97.0,
            fixed_pro: 95.0,
            recommended_flash: 97.0,
            recommended_pro: 95.0,
            auto_selection: false,
        }
    );
    assert_eq!(
        automatic.thresholds().unwrap(),
        Thresholds {
            fixed_flash: 97.0,
            fixed_pro: 95.0,
            ..defaults
        }
    );
}
