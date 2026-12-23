//! Dedicated lab boot. Use the installed DHCP engine, then verify the
//! fixture's effective binding before delegating anything to a child.
use absd_net::{
    NicLink,
    dhcp::managed::{Engine, Managed, Phase, Status},
    serve::{Ipv4Binding, Ipv4State},
};
use absd_netstack::adapter::NativeStack;

type Stack = NativeStack<Managed<NicLink>>;

pub(super) fn step(stack: &mut Stack) -> Result<Status, String> {
    stack.poll();
    stack.drive_dhcp().ok_or_else(|| "DHCP disabled".into())
}

pub(super) fn acquire() -> Result<(Stack, Ipv4Binding, Status), String> {
    let nic = NicLink::from_startup().map_err(|e| format!("NIC {e:?}"))?;
    let mut stack = NativeStack::open_managed(nic, None).map_err(|e| format!("stack {e:?}"))?;
    let until = absd_runtime::boot_millis().saturating_add(35_000);
    loop {
        let status = step(&mut stack)?;
        if absd_runtime::boot_millis() >= until {
            return Err(format!("acquisition deadline {status:?}"));
        }
        if matches!(status.phase, Phase::Bound { .. }) {
            let binding = stack.ipv4_binding();
            let expected = Ipv4State {
                address: [192, 0, 2, 100],
                prefix: 24,
                gateway: Some([192, 0, 2, 1]),
            };
            if !binding.dhcp
                || binding.ipv4 != Some(expected)
                || binding.resolver != expected.gateway
                || stack.dhcp_lease().is_none()
            {
                return Err(format!("unexpected fixture binding {binding:?}"));
            }
            println!("MANAGED DHCP BOUND {binding:?} {status:?}");
            return Ok((stack, binding, status));
        }
        stack.wait(10);
    }
}

pub(super) fn retire(mut stack: Stack) -> Result<(), String> {
    if stack.release_dhcp() != Some(Ok(())) {
        return Err("DHCP release submission failed".into());
    }
    let after = stack.ipv4_binding();
    if after.ipv4.is_some()
        || after.resolver.is_some()
        || stack.dhcp_lease().is_some()
        || !stack.service_resources_idle()
    {
        return Err(format!("retained state after release {after:?}"));
    }
    println!("MANAGED DHCP RELEASE submitted binding=withdrawn");
    Ok(())
}

pub(super) fn run() -> Result<(), String> {
    absd_runtime::link_anchor();
    let (mut stack, initial, lease) = acquire()?;
    let until = absd_runtime::boot_millis().saturating_add(130_000);
    let mut renewing = false;
    let mut rebinding = false;
    loop {
        let status = step(&mut stack)?;
        let now = absd_runtime::boot_millis();
        if now >= until {
            return Err(format!("lifecycle deadline {status:?}"));
        }
        let binding = stack.ipv4_binding();
        if status.phase == Phase::Expired {
            if !renewing
                || !rebinding
                || now < lease.expires_ms
                || binding.ipv4.is_some()
                || binding.resolver.is_some()
                || stack.dhcp_lease().is_some()
                || !stack.service_resources_idle()
            {
                return Err(format!("incomplete expiry {binding:?}"));
            }
            println!("MANAGED DHCP EXPIRED observed_ms={now} binding=withdrawn");
            return Ok(());
        }
        if binding != initial {
            return Err(format!("binding changed {binding:?}"));
        }
        match status.phase {
            Phase::Renewing if !renewing => {
                renewing = true;
                println!("MANAGED DHCP RENEWING observed_ms={now}");
            }
            Phase::Rebinding if !rebinding => {
                rebinding = true;
                println!("MANAGED DHCP REBINDING observed_ms={now}");
            }
            Phase::Bound { .. } if renewing && status.expires_ms > lease.expires_ms => {
                println!("MANAGED DHCP RENEWED observed_ms={now} {status:?}");
                return retire(stack);
            }
            _ => {}
        }
        stack.wait(10);
    }
}
