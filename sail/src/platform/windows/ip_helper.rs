//! The IP Helper calls route management makes, as sing-tun makes them
//! through winipcfg: interfaces by LUID, their addresses, parameters and
//! DNS, routes, and the notices of changes to routes, interfaces and an
//! interface's DNS servers.
//!
//! Without the TUN only the interfaces and the notices are asked for.
#![cfg_attr(not(feature = "inbound-tun"), allow(dead_code))]

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, HANDLE, INVALID_HANDLE_VALUE,
    NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{
    IpDadStatePreferred, RouterDiscoveryDisabled, ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC,
    MIB_IPPROTO_NETMGMT, SOCKADDR_INET,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegNotifyChangeKeyValue, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_NOTIFY,
    REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_THREAD_AGNOSTIC,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, RegisterWaitForSingleObject, UnregisterWaitEx, INFINITE, WT_EXECUTEDEFAULT,
};

/// A Win32 error code as an io::Error; success as Ok.
fn check(code: u32) -> io::Result<()> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

fn family(v6: bool) -> ADDRESS_FAMILY {
    if v6 {
        AF_INET6
    } else {
        AF_INET
    }
}

pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn from_wide(s: &[u16]) -> String {
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    String::from_utf16_lossy(&s[..end])
}

pub(crate) fn sockaddr(address: IpAddr) -> SOCKADDR_INET {
    let mut out = SOCKADDR_INET::default();
    match address {
        IpAddr::V4(v4) => {
            out.Ipv4.sin_family = AF_INET;
            out.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
        }
        IpAddr::V6(v6) => {
            out.Ipv6.sin6_family = AF_INET6;
            out.Ipv6.sin6_addr.u.Byte = v6.octets();
        }
    }
    out
}

fn address(sockaddr: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: the family says which member is set.
    unsafe {
        match sockaddr.si_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                sockaddr.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            ))),
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(sockaddr.Ipv6.sin6_addr.u.Byte))),
            _ => None,
        }
    }
}

/// An interface, by its locally unique identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) struct Luid(pub u64);

impl Luid {
    fn raw(self) -> NET_LUID_LH {
        NET_LUID_LH { Value: self.0 }
    }

    fn of(raw: &NET_LUID_LH) -> Luid {
        // SAFETY: every bit pattern is a u64.
        Luid(unsafe { raw.Value })
    }

    /// The interface of the name (alias) Windows shows.
    pub(crate) fn by_alias(alias: &str) -> io::Result<Luid> {
        let mut luid = NET_LUID_LH::default();
        let alias = wide(alias);
        // SAFETY: a NUL-terminated wide string and a place for the result.
        check(unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) })?;
        Ok(Luid::of(&luid))
    }

    /// The name (alias) Windows shows.
    pub(crate) fn alias(self) -> io::Result<String> {
        let mut alias = [0u16; 257];
        // SAFETY: the buffer is as long as said.
        check(unsafe {
            ConvertInterfaceLuidToAlias(&self.raw(), alias.as_mut_ptr(), alias.len())
        })?;
        Ok(from_wide(&alias))
    }

    /// The interface of the index `index`.
    pub(crate) fn by_index(index: u32) -> io::Result<Luid> {
        let mut luid = NET_LUID_LH::default();
        // SAFETY: a place for the result.
        check(unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) })?;
        Ok(Luid::of(&luid))
    }

    pub(crate) fn index(self) -> io::Result<u32> {
        let mut index = 0;
        // SAFETY: a place for the result.
        check(unsafe { ConvertInterfaceLuidToIndex(&self.raw(), &mut index) })?;
        Ok(index)
    }

    /// Its GUID as the registry names its keys: "{6B29FC40-...}".
    fn guid_name(self) -> io::Result<String> {
        let g = self.guid()?;
        Ok(format!(
            "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
            g.data1,
            g.data2,
            g.data3,
            g.data4[0],
            g.data4[1],
            g.data4[2],
            g.data4[3],
            g.data4[4],
            g.data4[5],
            g.data4[6],
            g.data4[7]
        ))
    }

    fn guid(self) -> io::Result<GUID> {
        let mut guid: GUID = unsafe { std::mem::zeroed() };
        // SAFETY: a place for the result.
        check(unsafe { ConvertInterfaceLuidToGuid(&self.raw(), &mut guid) })?;
        Ok(guid)
    }

    /// Whether the interface is there still: an adapter removed is not.
    pub(crate) fn exists(self) -> bool {
        self.row().is_ok()
    }

    /// Whether it is up (OperStatus): a disabled adapter, or one whose
    /// device stopped, is not.
    pub(crate) fn up(self) -> io::Result<bool> {
        Ok(self.row()?.OperStatus == IfOperStatusUp)
    }

    /// Its unicast addresses, of both families.
    pub(crate) fn addresses(self) -> io::Result<Vec<IpAddr>> {
        Ok(unicast_addresses(AF_UNSPEC)?
            .iter()
            .filter(|row| Luid::of(&row.InterfaceLuid) == self)
            .filter_map(|row| address(&row.Address))
            .collect())
    }

    fn row(self) -> io::Result<MIB_IF_ROW2> {
        let mut row = MIB_IF_ROW2 {
            InterfaceLuid: self.raw(),
            ..Default::default()
        };
        // SAFETY: the row says which interface.
        check(unsafe { GetIfEntry2(&mut row) })?;
        Ok(row)
    }

    /// Whether its TCP/IP interface of the family is there yet.
    pub(crate) fn has_ip_interface(self, v6: bool) -> bool {
        self.ip_interface(v6).is_ok()
    }

    fn ip_interface(self, v6: bool) -> io::Result<MIB_IPINTERFACE_ROW> {
        let mut row = MIB_IPINTERFACE_ROW::default();
        // SAFETY: initialized, then the family and interface said.
        unsafe { InitializeIpInterfaceEntry(&mut row) };
        row.Family = family(v6);
        row.InterfaceLuid = self.raw();
        // SAFETY: as above.
        check(unsafe { GetIpInterfaceEntry(&mut row) })?;
        Ok(row)
    }

    /// Replaces its addresses of the family of `addresses`' with them.
    pub(crate) fn set_addresses(self, v6: bool, addresses: &[(IpAddr, u8)]) -> io::Result<()> {
        for row in unicast_addresses(family(v6))? {
            if Luid::of(&row.InterfaceLuid) == self {
                // SAFETY: a row the system gave.
                let _ = unsafe { DeleteUnicastIpAddressEntry(&row) };
            }
        }
        for &(address, len) in addresses {
            let mut row = MIB_UNICASTIPADDRESS_ROW::default();
            // SAFETY: initialized, then filled.
            unsafe { InitializeUnicastIpAddressEntry(&mut row) };
            row.InterfaceLuid = self.raw();
            row.Address = sockaddr(address);
            row.OnLinkPrefixLength = len;
            row.DadState = IpDadStatePreferred;
            // SAFETY: as above.
            match unsafe { CreateUnicastIpAddressEntry(&row) } {
                ERROR_OBJECT_ALREADY_EXISTS => {}
                code => check(code)?,
            }
        }
        Ok(())
    }

    /// sing-tun's parameters for the TUN (tun_windows.go:123-161): no
    /// router discovery or DAD, the MTU, and, when it routes, metric 0.
    pub(crate) fn configure(self, v6: bool, mtu: u32, route: bool) -> io::Result<()> {
        let mut row = self.ip_interface(v6)?;
        if !v6 {
            row.ForwardingEnabled = true;
        }
        row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
        row.DadTransmits = 0;
        row.ManagedAddressConfigurationSupported = false;
        row.OtherStatefulConfigurationSupported = false;
        row.NlMtu = mtu;
        if route {
            row.UseAutomaticMetric = false;
            row.Metric = 0;
        }
        // IPv4 takes no site prefix length (winipcfg's Set does the same).
        if !v6 {
            row.SitePrefixLength = 0;
        }
        // SAFETY: a row the system gave, changed.
        check(unsafe { SetIpInterfaceEntry(&mut row) })
    }

    /// The DNS servers of one family, and whether its name is registered.
    /// None registers nothing, as `DisableDNSRegistration` does.
    pub(crate) fn set_dns(self, v6: bool, servers: &[IpAddr]) -> io::Result<()> {
        let list: Vec<String> = servers.iter().map(IpAddr::to_string).collect();
        let mut list = wide(&list.join(","));
        let mut flags = DNS_SETTING_NAMESERVER
            | DNS_SETTING_REGISTRATION_ENABLED
            | DNS_SETTING_REGISTER_ADAPTER_NAME;
        if v6 {
            flags |= DNS_SETTING_IPV6;
        }
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: u64::from(flags),
            NameServer: list.as_mut_ptr(),
            RegistrationEnabled: 0,
            RegisterAdapterName: 0,
            ..unsafe { std::mem::zeroed() }
        };
        // SAFETY: the settings and the list they point to outlive the call.
        check(unsafe { SetInterfaceDnsSettings(self.guid()?, &settings) })
    }

    /// The DNS servers of one family as set on it (the adapter's, not
    /// those DHCP gave), as `set_dns` sets them.
    pub(crate) fn dns(self, v6: bool) -> io::Result<Vec<IpAddr>> {
        let mut settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: if v6 { u64::from(DNS_SETTING_IPV6) } else { 0 },
            ..Default::default()
        };
        // SAFETY: the system fills the settings; freed below.
        check(unsafe { GetInterfaceDnsSettings(self.guid()?, &mut settings) })?;
        let mut list = Vec::new();
        let mut c = settings.NameServer;
        // SAFETY: a NUL-terminated wide string of the settings, if any.
        unsafe {
            while !c.is_null() && *c != 0 {
                list.push(*c);
                c = c.add(1);
            }
        }
        // SAFETY: the settings GetInterfaceDnsSettings filled, freed once.
        unsafe { FreeInterfaceDnsSettings(&mut settings) };
        Ok(servers(&String::from_utf16_lossy(&list)))
    }
}

/// The servers of a list as Windows keeps it: separated by commas or
/// spaces. What is not an address is left out.
fn servers(list: &str) -> Vec<IpAddr> {
    list.split([',', ' '])
        .filter_map(|server| server.trim().parse().ok())
        .collect()
}

fn unicast_addresses(family: ADDRESS_FAMILY) -> io::Result<Vec<MIB_UNICASTIPADDRESS_ROW>> {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: the table is freed below.
    check(unsafe { GetUnicastIpAddressTable(family, &mut table) })?;
    // SAFETY: NumEntries rows follow, as the system wrote them.
    let rows = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize).to_vec()
    };
    // SAFETY: the table GetUnicastIpAddressTable allocated, freed once.
    unsafe { FreeMibTable(table as *const _) };
    Ok(rows)
}

fn forward_rows(family: ADDRESS_FAMILY) -> io::Result<Vec<MIB_IPFORWARD_ROW2>> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: the table is freed below.
    check(unsafe { GetIpForwardTable2(family, &mut table) })?;
    // SAFETY: NumEntries rows follow, as the system wrote them.
    let rows = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize).to_vec()
    };
    // SAFETY: the table GetIpForwardTable2 allocated, freed once.
    unsafe { FreeMibTable(table as *const _) };
    Ok(rows)
}

/// A route through an interface.
fn forward_row(luid: Luid, (address, len): (IpAddr, u8), next_hop: IpAddr) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: initialized, then filled.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = luid.raw();
    row.DestinationPrefix = IP_ADDRESS_PREFIX {
        Prefix: sockaddr(address),
        PrefixLength: len,
    };
    row.NextHop = sockaddr(next_hop);
    row.Metric = 0;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row
}

/// Adds a route to `prefix` through `luid`, `next_hop` its gateway, with
/// metric 0; one there already is taken as added.
pub(crate) fn add_route(luid: Luid, prefix: (IpAddr, u8), next_hop: IpAddr) -> io::Result<()> {
    // SAFETY: a filled row.
    match unsafe { CreateIpForwardEntry2(&forward_row(luid, prefix, next_hop)) } {
        ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
        code => check(code),
    }
}

/// Removes it; one gone already is taken as removed.
pub(crate) fn delete_route(luid: Luid, prefix: (IpAddr, u8), next_hop: IpAddr) -> io::Result<()> {
    // SAFETY: a filled row.
    match unsafe { DeleteIpForwardEntry2(&forward_row(luid, prefix, next_hop)) } {
        ERROR_NOT_FOUND => Ok(()),
        code => check(code),
    }
}

/// The route a packet to `destination` takes, of all the system's, as
/// the system picks it: the longest prefix, then the lowest route and
/// interface metric. Its interface's index, prefix and prefix length.
pub(crate) fn best_route(destination: IpAddr) -> io::Result<(u32, IpAddr, u8)> {
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    // SAFETY: no interface or source to keep to; places for the results.
    check(unsafe {
        GetBestRoute2(
            std::ptr::null(),
            0,
            std::ptr::null(),
            &sockaddr(destination),
            0,
            &mut row,
            &mut source,
        )
    })?;
    let prefix = address(&row.DestinationPrefix.Prefix)
        .ok_or_else(|| io::Error::other("a route of no known family"))?;
    Ok((
        row.InterfaceIndex,
        prefix,
        row.DestinationPrefix.PrefixLength,
    ))
}

/// A route: its interface's index, prefix, prefix length and next hop.
pub(crate) type Route = (u32, IpAddr, u8, Option<IpAddr>);

/// The routes of one family.
pub(crate) fn routes(v6: bool) -> io::Result<Vec<Route>> {
    Ok(forward_rows(family(v6))?
        .iter()
        .filter_map(|row| {
            let prefix = address(&row.DestinationPrefix.Prefix)?;
            Some((
                row.InterfaceIndex,
                prefix,
                row.DestinationPrefix.PrefixLength,
                address(&row.NextHop),
            ))
        })
        .collect())
}

/// Whether the interface is up and neither loopback nor, when
/// `physical`, virtual (a TUN, wintun's or another VPN's).
fn usable(row: &MIB_IF_ROW2, physical: bool) -> bool {
    row.OperStatus == IfOperStatusUp
        && row.Type != IF_TYPE_SOFTWARE_LOOPBACK
        && !(physical && row.Type == IF_TYPE_PROP_VIRTUAL)
}

/// The interface of the default route (`0.0.0.0/0` or `::/0`) with the lowest
/// route and interface metric, among those up, connected and not virtual, as
/// sing-tun picks it (monitor_windows.go:60-115).
fn default_interface_for(v6: bool) -> io::Result<Luid> {
    let mut best: Option<(u64, Luid)> = None;
    for route in forward_rows(family(v6))? {
        if route.DestinationPrefix.PrefixLength != 0 {
            continue;
        }
        let luid = Luid::of(&route.InterfaceLuid);
        let Ok(row) = luid.row() else {
            continue;
        };
        if !usable(&row, true) {
            continue;
        }
        let Ok(ip) = luid.ip_interface(v6) else {
            continue;
        };
        if !ip.Connected {
            continue;
        }
        let metric = u64::from(route.Metric) + u64::from(ip.Metric);
        if best.is_none_or(|(m, _)| metric < m) {
            best = Some((metric, luid));
        }
    }
    best.map(|(_, luid)| luid).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            if v6 {
                "no IPv6 default route through an interface that is up and connected"
            } else {
                "no IPv4 default route through an interface that is up and connected"
            },
        )
    })
}

/// The interface of the IPv4 default route with the lowest route and
/// interface metric, among those up, connected and not virtual.
pub(crate) fn default_interface() -> io::Result<Luid> {
    default_interface_for(false)
}

/// The interface of the IPv4 default route, falling back to the IPv6 default
/// route on IPv6-only networks.
pub(crate) fn default_interface_any() -> io::Result<Luid> {
    default_interface_for(false).or_else(|_| default_interface_for(true))
}

/// The networks the interfaces that are up are directly on, loopback
/// aside: address, prefix length, interface name.
pub(crate) fn subnets() -> io::Result<Vec<(IpAddr, u8, String)>> {
    let mut interfaces: HashMap<Luid, Option<String>> = HashMap::new();
    let mut subnets = Vec::new();
    for row in unicast_addresses(AF_UNSPEC)? {
        let luid = Luid::of(&row.InterfaceLuid);
        let name = interfaces.entry(luid).or_insert_with(|| {
            luid.row()
                .ok()
                .filter(|row| usable(row, false))
                .and_then(|_| luid.alias().ok())
        });
        if let (Some(name), Some(address)) = (name.clone(), address(&row.Address)) {
            subnets.push((address, row.OnLinkPrefixLength, name));
        }
    }
    Ok(subnets)
}

/// Whether the system has an interface of this name (alias).
pub(crate) fn interface_exists(alias: &str) -> bool {
    Luid::by_alias(alias).is_ok()
}

/// Empties the system's DNS cache, as sing-tun does after routing: its
/// answers were for the network before. `DnsFlushResolverCache` is not
/// in the SDK's headers; it is looked up.
pub(crate) fn flush_dns_cache() {
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    let dnsapi = wide("dnsapi.dll");
    // SAFETY: a NUL-terminated name; the function, if there, takes nothing.
    unsafe {
        let module = LoadLibraryW(dnsapi.as_ptr());
        if module.is_null() {
            return;
        }
        if let Some(flush) = GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast()) {
            let flush: unsafe extern "system" fn() -> i32 = std::mem::transmute(flush);
            flush();
        }
    }
}

/// Notices of changes to routes and interfaces, while it lives.
pub(crate) struct ChangeNotices {
    handles: Vec<HANDLE>,
    /// Given to the callbacks; freed once they are cancelled.
    notify: *const tokio::sync::Notify,
}

// SAFETY: the handles are only cancelled, once, and the Notify is Sync.
unsafe impl Send for ChangeNotices {}
unsafe impl Sync for ChangeNotices {}

unsafe extern "system" fn on_route(
    context: *const core::ffi::c_void,
    _row: *const MIB_IPFORWARD_ROW2,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: the Notify ChangeNotices keeps until the callbacks stop.
    (*(context as *const tokio::sync::Notify)).notify_one();
}

unsafe extern "system" fn on_interface(
    context: *const core::ffi::c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: as in on_route.
    (*(context as *const tokio::sync::Notify)).notify_one();
}

unsafe extern "system" fn on_address(
    context: *const core::ffi::c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: as in on_route.
    (*(context as *const tokio::sync::Notify)).notify_one();
}

impl ChangeNotices {
    /// Notices on `notify` of any change to a route or an interface, of
    /// either family, as sing-tun takes them (monitor_windows.go:29-46),
    /// and to an address: an adapter that is not the default one gets or
    /// loses one without a route or interface notice, and the interfaces
    /// listed for a connection's choice of network change with it.
    pub(crate) fn start(notify: Arc<tokio::sync::Notify>) -> io::Result<ChangeNotices> {
        let mut this = ChangeNotices {
            handles: Vec::new(),
            notify: Arc::into_raw(notify),
        };
        let context = this.notify as *const core::ffi::c_void;
        let mut handle: HANDLE = std::ptr::null_mut();
        // SAFETY: the callback and its context live until cancelled.
        check(unsafe {
            NotifyRouteChange2(AF_UNSPEC, Some(on_route), context, false, &mut handle)
        })?;
        this.handles.push(handle);
        let mut handle: HANDLE = std::ptr::null_mut();
        // SAFETY: as above.
        check(unsafe {
            NotifyIpInterfaceChange(AF_UNSPEC, Some(on_interface), context, false, &mut handle)
        })?;
        this.handles.push(handle);
        let mut handle: HANDLE = std::ptr::null_mut();
        // SAFETY: as above.
        check(unsafe {
            NotifyUnicastIpAddressChange(AF_UNSPEC, Some(on_address), context, false, &mut handle)
        })?;
        this.handles.push(handle);
        Ok(this)
    }
}

impl Drop for ChangeNotices {
    fn drop(&mut self) {
        for &handle in &self.handles {
            // SAFETY: a handle a Notify call gave; cancelling waits for
            // callbacks running to return.
            unsafe { CancelMibChangeNotify2(handle) };
        }
        // SAFETY: the Arc into_raw made, released once no callback runs.
        unsafe { drop(Arc::from_raw(self.notify)) };
    }
}

/// Notices, while it lives, of each TCP/IP interface the system adds, of
/// either family, as its LUID and whether it is IPv6: as WireGuard for
/// Windows takes them (tunnel/interfacewatcher.go), an adapter's settings
/// go on the interface the system made, and again on one it makes anew.
pub(crate) struct InterfaceAdds {
    handle: HANDLE,
    /// Given to the callback; freed once it is cancelled.
    sender: *const std::sync::Mutex<std::sync::mpsc::Sender<(Luid, bool)>>,
}

// SAFETY: the handle is only cancelled, once, and the sender is behind a
// Mutex.
unsafe impl Send for InterfaceAdds {}
unsafe impl Sync for InterfaceAdds {}

unsafe extern "system" fn on_interface_added(
    context: *const core::ffi::c_void,
    row: *const MIB_IPINTERFACE_ROW,
    kind: MIB_NOTIFICATION_TYPE,
) {
    if kind != MibAddInstance || row.is_null() {
        return;
    }
    // SAFETY: a row the system gives for the call; the sender InterfaceAdds
    // keeps until the callback stops.
    let (luid, v6) = ((*row).InterfaceLuid, (*row).Family == AF_INET6);
    let sender = &*(context as *const std::sync::Mutex<std::sync::mpsc::Sender<(Luid, bool)>>);
    if let Ok(sender) = sender.lock() {
        let _ = sender.send((Luid::of(&luid), v6));
    }
}

impl InterfaceAdds {
    /// The interfaces added from now on, on the receiver; it ends when
    /// this is dropped.
    pub(crate) fn start() -> io::Result<(InterfaceAdds, std::sync::mpsc::Receiver<(Luid, bool)>)> {
        let (tx, rx) = std::sync::mpsc::channel();
        let sender = Box::into_raw(Box::new(std::sync::Mutex::new(tx)));
        let mut handle: HANDLE = std::ptr::null_mut();
        // SAFETY: the callback and its context live until cancelled.
        let status = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(on_interface_added),
                sender as *const core::ffi::c_void,
                false,
                &mut handle,
            )
        };
        if let Err(e) = check(status) {
            // SAFETY: the Box just made, which no callback has.
            unsafe { drop(Box::from_raw(sender)) };
            return Err(e);
        }
        Ok((InterfaceAdds { handle, sender }, rx))
    }
}

impl Drop for InterfaceAdds {
    fn drop(&mut self) {
        // SAFETY: a handle NotifyIpInterfaceChange gave; cancelling waits
        // for a callback running to return.
        unsafe { CancelMibChangeNotify2(self.handle) };
        // SAFETY: the Box into_raw made, released once no callback runs:
        // the receiver's loop ends with it.
        unsafe {
            drop(Box::from_raw(
                self.sender as *mut std::sync::Mutex<std::sync::mpsc::Sender<(Luid, bool)>>,
            ))
        };
    }
}

/// Notices of changes to an interface's DNS servers while it lives, which
/// IP Helper gives none of: they are values of its keys of Tcpip's and
/// Tcpip6's, which `set_dns` and Set-DnsClientServerAddress write.
pub(crate) struct DnsNotices {
    watches: Vec<KeyWatch>,
}

/// What a key's notice needs: given to the callback, freed once it is
/// unregistered.
struct KeyNotice {
    key: HKEY,
    event: HANDLE,
    notify: Arc<tokio::sync::Notify>,
}

struct KeyWatch {
    notice: Box<KeyNotice>,
    wait: HANDLE,
}

// SAFETY: the handles are only closed, once, and the Notify is Sync.
unsafe impl Send for DnsNotices {}
unsafe impl Sync for DnsNotices {}

/// Signals `event` at the key's next change, once; from any thread.
fn arm(key: HKEY, event: HANDLE) -> io::Result<()> {
    // SAFETY: a key and an event that live while the watch does.
    check(unsafe {
        RegNotifyChangeKeyValue(
            key,
            0,
            REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_THREAD_AGNOSTIC,
            event,
            1,
        )
    })
}

unsafe extern "system" fn on_key(context: *mut core::ffi::c_void, _timed_out: bool) {
    // SAFETY: the KeyNotice its KeyWatch keeps until the wait is
    // unregistered.
    let notice = &*(context as *const KeyNotice);
    // Armed again first, so that a change after the notice gives another.
    let _ = arm(notice.key, notice.event);
    notice.notify.notify_one();
}

impl DnsNotices {
    /// Notices on `notify` of a change to `luid`'s DNS servers, of the
    /// families asked for.
    pub(crate) fn start(
        luid: Luid,
        v4: bool,
        v6: bool,
        notify: Arc<tokio::sync::Notify>,
    ) -> io::Result<DnsNotices> {
        let guid = luid.guid_name()?;
        let mut this = DnsNotices {
            watches: Vec::new(),
        };
        for stack in [v4.then_some("Tcpip"), v6.then_some("Tcpip6")]
            .into_iter()
            .flatten()
        {
            let path = wide(&format!(
                r"SYSTEM\CurrentControlSet\Services\{}\Parameters\Interfaces\{}",
                stack, guid
            ));
            let mut key: HKEY = std::ptr::null_mut();
            // SAFETY: a NUL-terminated wide path and a place for the key.
            check(unsafe {
                RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_NOTIFY, &mut key)
            })?;
            // Kept from here, so that a failure below closes what is open.
            this.watches.push(KeyWatch {
                notice: Box::new(KeyNotice {
                    key,
                    event: std::ptr::null_mut(),
                    notify: notify.clone(),
                }),
                wait: std::ptr::null_mut(),
            });
            let watch = this.watches.last_mut().expect("just pushed");
            // SAFETY: an unnamed auto-reset event, unsignaled.
            let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
            if event.is_null() {
                return Err(io::Error::last_os_error());
            }
            watch.notice.event = event;
            arm(key, event)?;
            let context = &*watch.notice as *const KeyNotice as *const core::ffi::c_void;
            // SAFETY: the callback and its context live until unregistered.
            let registered = unsafe {
                RegisterWaitForSingleObject(
                    &mut watch.wait,
                    event,
                    Some(on_key),
                    context,
                    INFINITE,
                    WT_EXECUTEDEFAULT,
                )
            };
            if registered == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(this)
    }
}

impl Drop for KeyWatch {
    fn drop(&mut self) {
        // SAFETY: handles this watch made, each closed once; unregistering
        // waits for a callback running to return.
        unsafe {
            if !self.wait.is_null() {
                UnregisterWaitEx(self.wait, INVALID_HANDLE_VALUE);
            }
            RegCloseKey(self.notice.key);
            if !self.notice.event.is_null() {
                CloseHandle(self.notice.event);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each notice the network is followed by registers, and cancels on
    /// drop: routes, interfaces and addresses.
    #[test]
    fn change_notices_register_and_cancel() {
        let notify = Arc::new(tokio::sync::Notify::new());
        let notices = ChangeNotices::start(notify.clone()).unwrap();
        assert_eq!(notices.handles.len(), 3);
        drop(notices);
        // The context is released: the test holds the only reference.
        assert_eq!(Arc::strong_count(&notify), 1);
    }

    /// The default interface's DNS keys are watched, and released on
    /// drop.
    #[test]
    fn dns_notices_register_and_cancel() {
        let Ok(luid) = default_interface() else {
            return;
        };
        let notify = Arc::new(tokio::sync::Notify::new());
        let notices = DnsNotices::start(luid, true, false, notify.clone()).unwrap();
        assert_eq!(notices.watches.len(), 1);
        drop(notices);
        assert_eq!(Arc::strong_count(&notify), 1);
    }

    #[test]
    fn dns_server_lists_are_read() {
        let list = |s: &str| servers(s).iter().map(IpAddr::to_string).collect::<Vec<_>>();
        assert_eq!(list("172.19.0.2"), ["172.19.0.2"]);
        assert_eq!(list("1.1.1.1,8.8.8.8"), ["1.1.1.1", "8.8.8.8"]);
        assert_eq!(list("fdfe::2 1.1.1.1"), ["fdfe::2", "1.1.1.1"]);
        assert!(list("").is_empty());
    }

    #[test]
    fn addresses_go_to_sockaddrs_and_back() {
        for address in ["172.18.0.1", "fdfe:dcba:9876::1"] {
            let address: IpAddr = address.parse().unwrap();
            assert_eq!(super::address(&sockaddr(address)), Some(address));
        }
    }

    /// Only reads the system: its default interface, if it has one, is
    /// up and named, and every network is a real prefix.
    #[test]
    fn the_host_s_interfaces_are_read() {
        if let Ok(luid) = default_interface() {
            let alias = luid.alias().unwrap();
            assert!(!alias.is_empty());
            assert_eq!(Luid::by_alias(&alias).unwrap(), luid);
            assert!(luid.index().unwrap() > 0);
            assert!(interface_exists(&alias));
            assert_eq!(Luid::by_index(luid.index().unwrap()).unwrap(), luid);
            assert!(luid.up().unwrap());
            assert!(!luid.addresses().unwrap().is_empty());
            let (index, _, len) = best_route("1.0.0.1".parse().unwrap()).unwrap();
            assert!(index > 0 && len <= 32);
            assert!(routes(false).unwrap().iter().any(|r| r.2 == 0));
            luid.dns(false).unwrap();
        }
        assert!(!interface_exists("sail-no-such-interface"));
        for (address, len, name) in subnets().unwrap() {
            assert!(!name.is_empty());
            assert!(u32::from(len) <= if address.is_ipv4() { 32 } else { 128 });
        }
    }
}
