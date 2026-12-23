//! Native construction witness for the fixed two-load ELF fixture.
use super::description;
use absd_abi::syscall::*;
use absd_user::linux_launch::StaticExec;
use absd_user::{Error, declared, resource_census, syscall3};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Census {
    resources: ResourceCensus,
    account: [u64; FSD_ACCOUNT_USAGE_BYTES / 8],
    idle: i64,
}

fn census() -> Result<Census, String> {
    let mut account = [0; FSD_ACCOUNT_USAGE_BYTES / 8];
    let result = unsafe {
        syscall3(
            SYS_FSD_ACCOUNT_MODE,
            account.as_mut_ptr() as u64,
            FSD_ACCOUNT_USAGE_V1,
            0,
        )
    };
    if result != FSD_ACCOUNT_V1 {
        return Err(format!("expected inherited account, got {result}"));
    }
    let idle = unsafe {
        syscall3(
            SYS_SPAWN_CONSTRUCT,
            0,
            0,
            SPAWN_CONSTRUCT_DECLARED_FAIL_PROBE,
        )
    };
    if idle < 0 {
        return Err(format!("idle frame census {idle}"));
    }
    Ok(Census {
        resources: resource_census().map_err(description)?,
        account,
        idle,
    })
}

fn expect(census_expected: Census, step: &str) -> Result<(), String> {
    let actual = census()?;
    if actual != census_expected {
        return Err(format!(
            "{step} expected {census_expected:?}, got {actual:?}"
        ));
    }
    Ok(())
}

fn inject(phase: u64) -> Result<(), String> {
    let result = unsafe {
        syscall3(
            SYS_SPAWN_CONSTRUCT,
            phase,
            0,
            SPAWN_CONSTRUCT_DECLARED_FAIL_PROBE,
        )
    };
    if result != SPAWN_CONSTRUCT_DECLARED_V1 {
        return Err(format!("injection phase {phase} returned {result}"));
    }
    Ok(())
}

pub fn check_rollback(image: &StaticExec<'_>) -> Result<Census, String> {
    let baseline = census()?;
    if !matches!(
        declared::begin(image.declaration(), image.regions()),
        Err(Error::Rights)
    ) || !matches!(
        absd_user::spawn(absd_user::program::EXIT7),
        Err(Error::Rights)
    ) {
        return Err("legacy creation right escaped into accounted supervisor".into());
    }
    expect(baseline, "legacy refusal")?;

    inject(SPAWN_CONSTRUCT_DECLARED_FAIL_BEGIN)?;
    if !matches!(image.begin(), Err(Error::Again)) {
        return Err("BEGIN injection did not refuse".into());
    }
    expect(baseline, "BEGIN rollback")?;

    // Two 4 KiB PT_LOADs share one leaf. Thirty-two stack pages own another.
    // There are three upper tables, and two unbacked pages share the first leaf.
    let mut staged = baseline;
    staged.resources.frames += 2 + 32 + 2 + 3 + absd_abi::layout::KERNEL_STACK_PAGES as u64;
    staged.resources.processes += 1;
    staged.account[0] += 1;
    staged.idle += 2;

    let mut child = image.begin().map_err(description)?;
    expect(staged, "BEGIN census")?;
    inject(SPAWN_CONSTRUCT_DECLARED_FAIL_LOAD)?;
    if image.load(&mut child) != Err(Error::Again) {
        return Err("LOAD injection did not refuse".into());
    }
    // Check before the userspace abort guard can run.
    expect(baseline, "LOAD rollback")?;
    drop(child);

    let mut child = image.begin().map_err(description)?;
    image.load(&mut child).map_err(description)?;
    expect(staged, "LOAD census")?;
    inject(SPAWN_CONSTRUCT_DECLARED_FAIL_COMMIT)?;
    if child.commit() != Err(Error::Again) {
        return Err("COMMIT injection did not refuse".into());
    }
    expect(baseline, "COMMIT rollback")?;
    eprintln!(
        "LINUX ACCOUNTED ROLLBACK OK begin=1 load=1 commit=1 mapped={} idle=2 legacy=refused",
        staged.resources.frames - baseline.resources.frames
    );
    Ok(baseline)
}

pub fn check_finished(baseline: Census, status: u8) -> Result<(), String> {
    if status != 0 {
        return Err(format!("fixed-address witness exited {status}"));
    }
    expect(baseline, "child reaped")?;
    eprintln!("LINUX ACCOUNTED CENSUS OK frames=exact idle=exact account=exact");
    Ok(())
}
