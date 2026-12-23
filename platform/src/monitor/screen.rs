use absd_monitor::*;
use std::path::{Path, PathBuf};

use super::terminal::{Grid, Key, Size, Style};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Panel {
    Help,
    Filters,
    Columns,
    Search,
    Details,
    Query(Question),
}

pub struct Screen {
    view: View,
    resource: Option<Pressure>,
    settings: ProcessView,
    panel: Option<Panel>,
    answer: Option<Answer>,
    query_from_details: bool,
    previous_selection: Option<Selection>,
    search_before: String,
    follow: bool,
    offset: usize,
    panel_offset: usize,
    config_notice: Option<&'static str>,
}

impl Default for Screen {
    fn default() -> Self {
        Self {
            view: View::Custody,
            resource: None,
            settings: ProcessView::default(),
            panel: None,
            answer: None,
            query_from_details: false,
            previous_selection: None,
            search_before: String::new(),
            follow: true,
            offset: 0,
            panel_offset: 0,
            config_notice: None,
        }
    }
}

fn quantity(value: u64) -> String {
    const UNITS: [&str; 7] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    let mut unit = 0;
    let mut scale = 1;
    let scaled = u128::from(value) * 100;
    while unit + 1 < UNITS.len() && (scaled + scale * 512) / (scale * 1024) >= 100 {
        unit += 1;
        scale *= 1024;
    }
    let rounded = (scaled + scale / 2) / scale;
    let (whole, fraction) = (rounded / 100, rounded % 100);
    match fraction {
        0 => format!("{whole} {}", UNITS[unit]),
        n if n % 10 == 0 => format!("{whole}.{} {}", n / 10, UNITS[unit]),
        _ => format!("{whole}.{fraction:02} {}", UNITS[unit]),
    }
}

fn bytes(value: Option<u64>) -> String {
    value.map_or_else(|| "unknown".into(), quantity)
}

fn account(value: Account) -> String {
    format!("{}/{}", value.0, value.1)
}

fn personality(value: u64) -> String {
    match value {
        0 => "native".into(),
        1 => "Linux".into(),
        n => format!("class {n}"),
    }
}

fn class_name(class: Class) -> &'static str {
    match class {
        Class::Unknown => "unknown",
        Class::Productive => "productive",
        Class::Reservation => "reserved",
        Class::Unsettled => "unsettled",
    }
}

fn class_style(class: Class) -> Style {
    match class {
        Class::Unknown => Style::Muted,
        Class::Productive => Style::Normal,
        Class::Reservation => Style::Reserved,
        Class::Unsettled => Style::Warning,
    }
}

fn blocker(step: Blocker) -> &'static str {
    match step {
        Blocker::None => "n/a (does not apply)",
        Blocker::ReturnFrames => "return frames",
        Blocker::RetireEscrow => "retire FSD escrow",
        Blocker::RemoveMappings => "remove mappings",
        Blocker::QuiesceDevice => "quiesce device",
        Blocker::SuccessorRefused => "successor refused",
        Blocker::Unknown => "unknown",
    }
}

fn short_blocker(step: Blocker) -> &'static str {
    match step {
        Blocker::None => "n/a",
        Blocker::ReturnFrames => "frames",
        Blocker::RetireEscrow => "escrow",
        Blocker::RemoveMappings => "mappings",
        Blocker::QuiesceDevice => "device",
        Blocker::SuccessorRefused => "refused",
        Blocker::Unknown => "unknown",
    }
}

fn provider(payer: Payer) -> String {
    match payer {
        Payer::FsdAccount { slot, issue, .. } => format!("FSD {slot}/{issue}"),
        Payer::KernelDevice => "kernel device custody".into(),
    }
}

fn payer(holding: &Holding) -> String {
    match holding.payer {
        CustodyPayer::Process => holding
            .id
            .map_or_else(|| "process".into(), |id| format!("inc {}", id.number)),
        CustodyPayer::Provider(p) => provider(p),
    }
}

fn short_boot(id: [u8; 16]) -> String {
    format!("{:02x}{:02x}..{:02x}{:02x}", id[0], id[1], id[14], id[15])
}

fn duration(seconds: u64) -> String {
    format!(
        "{:02}:{:02}:{:02}",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

fn clipped(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.into();
    }
    if width < 4 {
        return text.chars().take(width).collect();
    }
    let cut: String = text.chars().take(width - 3).collect();
    format!("{cut}...")
}

fn note(grid: &mut Grid, row: usize, text: &str, style: Style) {
    grid.put(
        row,
        1,
        &clipped(text, grid.size.columns.saturating_sub(2)),
        style,
    );
}

fn meter(used: u64, total: u64, cells: usize) -> String {
    let filled = if total == 0 {
        0
    } else {
        let full_cells = (u128::from(used.min(total)) * cells as u128 / u128::from(total)) as usize;
        full_cells.max(usize::from(used > 0))
    };
    format!("[{}{}]", "|".repeat(filled), ".".repeat(cells - filled))
}

fn frame_meter(frames: absd_runtime::FrameStats, width: usize) -> (String, Style, bool) {
    let used = frames.allocated_frames;
    let total = frames
        .allocation_limit
        .unwrap_or_else(|| frames.free_frames.saturating_add(used));
    let percent = match total {
        0 => "?".into(),
        _ => {
            let percent = 100.0 * used as f64 / total as f64;
            if percent > 0.0 && percent < 0.01 {
                "<0.01%".into()
            } else {
                format!("{percent:.2}%")
            }
        }
    };
    let exhausted = frames.free_frames == 0 || used >= total;
    let mut display = format!(
        "{percent} {}/{}{}",
        bytes(used.checked_mul(frames.frame_bytes)),
        bytes(total.checked_mul(frames.frame_bytes)),
        if exhausted { " !" } else { "" }
    );
    let style = if exhausted {
        Style::Warning
    } else {
        heat(used, total)
    };
    let room = width.saturating_sub(display.len() + 3);
    if room >= 3 {
        display.push(' ');
        display.push_str(&meter(used, total, room.min(12)));
    }
    (display, style, room < 3)
}

fn heat(used: u64, total: u64) -> Style {
    match u128::from(used) * 100 {
        n if n > u128::from(total) * 85 => Style::High,
        n if n > u128::from(total) * 50 => Style::Warning,
        _ => Style::Normal,
    }
}

#[derive(Clone, Copy)]
struct Column {
    title: &'static str,
    width: usize,
    numeric: bool,
}

impl Column {
    const fn text(title: &'static str, width: usize) -> Self {
        Self {
            title,
            width,
            numeric: false,
        }
    }

    const fn number(title: &'static str, width: usize) -> Self {
        Self {
            title,
            width,
            numeric: true,
        }
    }
}

const PROCESS_COLUMNS: [Column; ProcessColumn::ALL.len()] = [
    Column::number("PID", 6),
    Column::number("CPU%", 6),
    Column::text("STATE", 11),
    Column::number("RESIDENT", 9),
    Column::number("CHARGED", 8),
    Column::number("SHARED", 7),
    Column::number("ALLOCATED", 10),
    Column::text("ACCT(id/inc)", 12),
    Column::text("PERSONALITY", 12),
];

struct Cell {
    text: Option<String>,
    absent: &'static str,
    style: Style,
}

impl Cell {
    fn text(text: impl Into<String>) -> Self {
        Self {
            text: Some(text.into()),
            absent: "?",
            style: Style::Normal,
        }
    }

    fn optional(text: Option<String>) -> Self {
        Self {
            style: if text.is_some() {
                Style::Normal
            } else {
                Style::Muted
            },
            text,
            absent: "?",
        }
    }

    fn inapplicable(text: Option<String>) -> Self {
        Self {
            absent: "-",
            ..Self::optional(text)
        }
    }

    fn styled(text: impl Into<String>, style: Style) -> Self {
        Self {
            text: Some(text.into()),
            absent: "?",
            style,
        }
    }
}

struct TableRow {
    target: Option<Target>,
    values: Vec<Cell>,
    marker: char,
    style: Style,
    exited: bool,
}

impl TableRow {
    fn new(row: ViewRow<'_>, values: Vec<Cell>) -> Self {
        Self {
            target: row.target(),
            values,
            marker: ' ',
            style: Style::Normal,
            exited: false,
        }
    }
}

struct Table {
    columns: Vec<Column>,
    rows: Vec<TableRow>,
    sort: Option<(usize, bool)>,
    note: String,
}

fn holding_owner(model: &Model, h: &Holding) -> String {
    match (model.holder_name(h), h.id) {
        (Some((name, pid)), _) => format!("{name} PID {pid}"),
        (None, Some(id)) => format!("inc {} (name not retained)", id.number),
        (None, None) => format!("PID {} (display)", h.pid),
    }
}

fn pid_inc(pid: u64, id: Option<Incarnation>) -> String {
    id.map_or_else(|| format!("{pid}/?"), |id| format!("{pid}/{}", id.number))
}

fn process_cells(
    row: ProcessRow<'_>,
    columns: &[ProcessColumn],
    memory_peak: (Option<u64>, Option<u64>),
) -> Vec<Cell> {
    let p = row.process;
    let mut name = p.name().to_string();
    if row.depth > 0 {
        let edge = if row.parent_hint { "~-" } else { "+-" };
        name = format!(
            "{}{edge}{} {name}",
            " ".repeat(2 * (row.depth - 1).min(3)),
            p.pid
        );
    }
    let mut values = vec![Cell::text(name)];
    values.extend(columns.iter().map(|col| {
        let text = match col {
            ProcessColumn::Pid => Some(p.pid.to_string()),
            ProcessColumn::Cpu => p.cpu_tenths.map(|n| format!("{}.{:01}", n / 10, n % 10)),
            ProcessColumn::State => Some(p.state.into()),
            ProcessColumn::Resident => p.memory.resident.map(quantity),
            ProcessColumn::Charged => p.memory.charged.map(quantity),
            ProcessColumn::Shared => p.memory.shared.map(quantity),
            ProcessColumn::Allocated => p.memory.allocated.map(quantity),
            ProcessColumn::Account => {
                return p.account.map_or_else(
                    || Cell::styled("unbound", Style::Muted),
                    |a| Cell::text(account(a)),
                );
            }
            ProcessColumn::Personality => p.personality.map(personality),
        };
        let mut cell = Cell::optional(text);
        cell.style = match col {
            ProcessColumn::Cpu => p.cpu_tenths.map_or(cell.style, |value| heat(value, 1000)),
            ProcessColumn::Resident => p
                .memory
                .resident
                .zip(memory_peak.0)
                .map_or(cell.style, |(used, total)| heat(used, total)),
            ProcessColumn::Charged => p
                .memory
                .charged
                .zip(memory_peak.1)
                .map_or(cell.style, |(used, total)| heat(used, total)),
            _ => cell.style,
        };
        cell
    }));
    values
}

fn size_cell(value: Option<u64>) -> Cell {
    value.map_or_else(
        || Cell::styled("?", Style::Muted),
        |n| Cell::text(quantity(n)),
    )
}

fn holding_line(row: ViewRow<'_>, holding: &Holding, values: Vec<Cell>) -> TableRow {
    let mut line = TableRow::new(row, values);
    line.style = class_style(holding.class);
    line.marker = match holding.class {
        Class::Unsettled => '!',
        Class::Reservation => '~',
        _ => ' ',
    };
    line
}

fn pressure_cells(model: &Model, kind: Pressure, width: usize) -> Vec<Cell> {
    let scope = model.system_scope();
    let unavailable = |code| Cell::styled(read_reason(code), Style::Muted);
    let summary = match kind {
        Pressure::Devices => Cell::styled("Capacity unknown", Style::Muted),
        _ if !scope => Cell::styled("Scope limited", Style::Muted),
        Pressure::Frames => match model.frames {
            Err(code) => unavailable(code),
            Ok(f) => {
                let (text, style, _) = frame_meter(f, width);
                Cell::styled(text, style)
            }
        },
        Pressure::Handles => model.census.map_or_else(unavailable, |c| {
            Cell::text(format!("{} live handles", c.handles))
        }),
        Pressure::Pipes => model.census.map_or_else(unavailable, |c| {
            Cell::text(format!("{} live pipes", c.pipes))
        }),
    };
    let covered = model.accounting.as_ref().ok().filter(|a| {
        a.boot.is_some() && a.exact.is_none() && matches!(kind, Pressure::Frames | Pressure::Pipes)
    });
    let mut classes = [0; 2];
    let mut reserved = 0;
    if let Some(accounting) = covered {
        for holding in accounting
            .holdings
            .iter()
            .filter(|h| kind.covers(h.resource))
        {
            match holding.class {
                Class::Productive => classes[0] += 1,
                Class::Reservation => reserved += 1,
                Class::Unsettled => classes[1] += 1,
                Class::Unknown => {}
            }
        }
    }
    vec![
        Cell::text(kind.name()),
        summary,
        if covered.is_some() {
            Cell::text(classes[0].to_string())
        } else {
            Cell::styled("?", Style::Muted)
        },
        if reserved > 0 {
            Cell::styled(reserved.to_string(), Style::Reserved)
        } else {
            Cell::styled("?", Style::Muted)
        },
        if covered.is_some() {
            Cell::text(classes[1].to_string())
        } else {
            Cell::styled("?", Style::Muted)
        },
    ]
}

impl Screen {
    fn table(&self, model: &Model, width: usize) -> Table {
        let source = model.rows(self.view, self.resource, &self.settings);
        let mut table = Table {
            columns: Vec::new(),
            rows: Vec::new(),
            sort: None,
            note: String::new(),
        };
        match (self.view, self.resource) {
            (View::Processes, _) => {
                let mut shown: Vec<_> = ProcessColumn::ALL
                    .into_iter()
                    .filter(|c| self.settings.columns[c.index()])
                    .collect();
                if !shown.contains(&self.settings.sort) {
                    shown.push(self.settings.sort);
                    shown.sort_by_key(|c| c.index());
                }
                table.sort = shown
                    .iter()
                    .position(|c| *c == self.settings.sort)
                    .map(|i| (i + 1, self.settings.descending));
                table.columns.push(Column::text("PROCESS", 13));
                table
                    .columns
                    .extend(shown.iter().map(|c| PROCESS_COLUMNS[c.index()]));
                let memory_peak = source
                    .iter()
                    .filter_map(|r| match r {
                        ViewRow::Process(row) => Some(row.process.memory),
                        _ => None,
                    })
                    .fold((None, None), |(resident, charged), memory| {
                        (resident.max(memory.resident), charged.max(memory.charged))
                    });
                for row in source {
                    if let ViewRow::Process(p) = row {
                        let mut line = TableRow::new(row, process_cells(p, &shown, memory_peak));
                        line.exited = p.process.exited;
                        table.rows.push(line);
                    }
                }
                if table.rows.is_empty() {
                    table.note = "No matching processes in this sample.".into();
                }
            }
            (View::Custody, _) => {
                let compact = width < 80;
                let show_payer = width >= 92;
                table.columns = vec![
                    Column::text("HOLDER", if compact { 7 } else { 26 }),
                    Column::text("HOLDS", if compact { 7 } else { 10 }),
                    Column::number(
                        "SIZE",
                        if compact {
                            4
                        } else if show_payer {
                            11
                        } else {
                            8
                        },
                    ),
                    Column::text("AGE", 9),
                    Column::text("WAITS ON", if compact { 8 } else { 17 }),
                ];
                if show_payer {
                    table.columns.insert(1, Column::text("PAYER", 8));
                }
                for row in source {
                    let ViewRow::Holding(h) = row else { continue };
                    let mut values = vec![
                        Cell::text(holding_owner(model, h)),
                        Cell::text(match (compact, h.resource) {
                            (true, Resource::ChargedFrames) => "Frames",
                            (true, Resource::FsdEscrow(_)) => "Escrow",
                            (true, Resource::UserDevice(_)) => "Device",
                            _ => h.resource.name(),
                        }),
                        size_cell(h.charged_bytes),
                        Cell::styled("no source", Style::Muted),
                        Cell::text(if compact {
                            short_blocker(h.blocker)
                        } else {
                            blocker(h.blocker)
                        }),
                    ];
                    if show_payer {
                        values.insert(1, Cell::text(payer(h)));
                    }
                    table.rows.push(holding_line(row, h, values));
                }
                if !table.rows.is_empty() {
                    table.note = "Size ? = unknown.".into();
                }
            }
            (View::Resources, None) => {
                table.columns = vec![
                    Column::text("RESOURCE", 15),
                    Column::text("HOLDER", 26),
                    Column::text("PAYER", 14),
                    Column::text("CLASS", 11),
                ];
                for row in source {
                    let ViewRow::Holding(h) = row else { continue };
                    let resource = match h.resource {
                        Resource::FsdEscrow(issue) => format!("FSD lease #{issue}"),
                        Resource::UserDevice(issue) => format!("Device #{issue}"),
                        Resource::ChargedFrames => h.resource.name().into(),
                    };
                    table.rows.push(holding_line(
                        row,
                        h,
                        vec![
                            Cell::text(resource),
                            Cell::text(holding_owner(model, h)),
                            Cell::text(payer(h)),
                            Cell::styled(class_name(h.class), class_style(h.class)),
                        ],
                    ));
                }
                table.note = "Inventory of recorded resource occurrences.".into();
            }
            (
                View::Resources | View::Pressure,
                Some(Pressure::Frames | Pressure::Pipes | Pressure::Devices),
            ) => {
                table.columns = vec![
                    Column::text("HOLDER", if width < 60 { 12 } else { 19 }),
                    Column::number("PID/INC", 11),
                    Column::number("CHARGE", 11),
                    Column::text("CLASS", 11),
                    Column::text("WAITS ON", 19),
                ];
                for row in source {
                    let ViewRow::Holding(h) = row else { continue };
                    table.rows.push(holding_line(
                        row,
                        h,
                        vec![
                            Cell::text(
                                model.holder_name(h).map_or_else(
                                    || holding_owner(model, h),
                                    |(name, _)| name.into(),
                                ),
                            ),
                            Cell::text(pid_inc(h.pid, h.id)),
                            size_cell(h.charged_bytes),
                            Cell::styled(class_name(h.class), class_style(h.class)),
                            Cell::inapplicable(
                                (h.blocker != Blocker::None).then(|| blocker(h.blocker).into()),
                            ),
                        ],
                    ));
                }
                table.note = if table.rows.is_empty() {
                    "No covered holders for this resource in the sample.".into()
                } else {
                    "Holders contributing to this pressure category.".into()
                };
            }
            (View::Pressure, None) => {
                let summary_width = if width < 80 { 18 } else { (width - 56).min(45) };
                table.columns = vec![
                    Column::text("RESOURCE", if width < 80 { 18 } else { 20 }),
                    Column::text("PRESSURE", summary_width),
                    Column::number("PRODUCTIVE", 10),
                    Column::number("RESERVED", 8),
                    Column::number("UNSETTLED", 9),
                ];
                for row in source {
                    if let ViewRow::Pressure(_, kind) = row {
                        table.rows.push(TableRow::new(
                            row,
                            pressure_cells(model, kind, summary_width),
                        ));
                    }
                }
                table.note = if model.system_scope() {
                    "Counts cover recorded holdings. ? means unknown.".into()
                } else {
                    "Global totals: Requires Diagnostics READ.".into()
                };
            }
            (View::Resources | View::Pressure, Some(Pressure::Handles)) => {
                table.columns = vec![
                    Column::text("HOLDER", if width < 60 { 16 } else { 25 }),
                    Column::number("PID/INC", 11),
                    Column::number("HANDLES", 8),
                ];
                for row in source {
                    if let ViewRow::Process(p) = row {
                        table.rows.push(TableRow::new(
                            row,
                            vec![
                                Cell::text(p.process.name()),
                                Cell::text(pid_inc(p.process.pid, p.process.id)),
                                Cell::text(p.process.handles.to_string()),
                            ],
                        ));
                    }
                }
                table.note =
                    "Per-process handle counts. Individual handle attribution unknown.".into();
            }
            (View::Services, _) => {
                table.columns = vec![
                    Column::text("SERVICE", 9),
                    Column::text("STATE", 11),
                    Column::number("INC", 6),
                    Column::number("GEN", 5),
                ];
                for row in source {
                    if let ViewRow::Service(s) = row {
                        table.rows.push(TableRow::new(
                            row,
                            vec![
                                Cell::text(service_name(s.topic)),
                                Cell::text(s.report.state_name()),
                                Cell::inapplicable(s.id.map(|id| id.number.to_string())),
                                Cell::inapplicable(
                                    (s.report.generation != 0)
                                        .then(|| s.report.generation.to_string()),
                                ),
                            ],
                        ));
                    }
                }
                table.note = model.services.as_ref().map_or_else(
                    |&code| format!("Init status unavailable. {}", read_reason(code)),
                    |_| "Health, restarts and dependencies unavailable.".into(),
                );
            }
            (View::Authority, _) => {
                table.columns = vec![
                    Column::text("ITEM / HOLDER", if width < 80 { 13 } else { 37 }),
                    Column::number("INC", 6),
                    Column::text(
                        "RECORDED EDGE",
                        width
                            .saturating_sub(if width < 80 { 27 } else { 50 })
                            .min(43),
                    ),
                ];
                for row in source {
                    let (label, authority) = match row {
                        ViewRow::Process(p) => (row.label(), p.process.authority),
                        ViewRow::Holding(h) => (
                            format!("{} / {}", h.resource.name(), holding_owner(model, h)),
                            h.authority,
                        ),
                        _ => continue,
                    };
                    let edge = match authority {
                        RecordedAuthority::Edge(edge) => Cell::text(edge_summary(edge)),
                        RecordedAuthority::Unreadable => {
                            Cell::styled("unreadable record", Style::Warning)
                        }
                        RecordedAuthority::Absent => continue,
                    };
                    table.rows.push(TableRow::new(
                        row,
                        vec![
                            Cell::text(label),
                            Cell::optional(
                                row.target()
                                    .and_then(Target::incarnation)
                                    .map(|id| id.number.to_string()),
                            ),
                            edge,
                        ],
                    ));
                }
                table.note = if table.rows.is_empty() {
                    "No recorded authority edges in this sample.".into()
                } else {
                    "Enter opens the edge and its recorded source. Coverage is direct.".into()
                };
            }
        }
        table
    }

    fn draw_table(
        &mut self,
        grid: &mut Grid,
        model: &Model,
        table: Table,
        start: usize,
        end: usize,
    ) {
        let width = grid.size.columns.saturating_sub(4);
        let height = end.saturating_sub(start + 1);
        let selected = self
            .previous_selection
            .as_ref()
            .or(model.selection.as_ref());
        let index = table
            .rows
            .iter()
            .position(|row| row.target.is_some() && row.target == selected.map(|s| s.target));
        if self.follow
            && let Some(i) = index
        {
            if i < self.offset {
                self.offset = i;
            }
            if i >= self.offset + height {
                self.offset = (i + 1).saturating_sub(height);
            }
        }
        self.offset = self.offset.min(table.rows.len().saturating_sub(height));
        let visible: Vec<_> = table.rows.iter().skip(self.offset).take(height).collect();
        let mut columns = Vec::new();
        let mut hidden = Vec::new();
        let mut used = 0;
        for (i, column) in table.columns.iter().enumerate() {
            let has_data =
                visible.is_empty() || visible.iter().any(|row| row.values[i].text.is_some());
            if !has_data && i > 0 {
                hidden.push(column.title);
            }
            if (i == 0 || has_data) && used + column.width < width {
                columns.push((i, *column));
                used += column.width + 1;
            }
        }
        if let Some((_, first)) = columns.first_mut() {
            first.width += width.saturating_sub(used).min(26);
        }
        let mut notes = table.note;
        if !hidden.is_empty() {
            if !notes.is_empty() {
                notes.push_str("  ");
            }
            notes.push_str(&format!("{} unavailable.", hidden.join(", ")));
        }
        note(grid, start.saturating_sub(1), &notes, Style::Muted);
        let mut col = 3;
        for (i, column) in &columns {
            let title = if let Some((sort, descending)) = table.sort
                && sort == *i
            {
                format!("{}{}", column.title, if descending { "v" } else { "^" })
            } else {
                column.title.into()
            };
            field(grid, start, col, *column, &title, Style::Header);
            col += column.width + 1;
        }
        for (y, row) in visible.into_iter().enumerate() {
            let y = y + start + 1;
            let active = row.target.is_some() && row.target == selected.map(|s| s.target);
            let exited =
                row.exited || (active && selected.is_some_and(|s| s.presence == Presence::Exited));
            grid.put(y, 0, if active { ">" } else { " " }, Style::Normal);
            grid.put(
                y,
                1,
                &if row.marker != ' ' {
                    row.marker
                } else if exited {
                    'x'
                } else {
                    ' '
                }
                .to_string(),
                row.style,
            );
            let mut col = 3;
            for &(i, column) in &columns {
                let cell = &row.values[i];
                let style = if cell.style != Style::Normal {
                    cell.style
                } else if exited && row.style == Style::Normal {
                    Style::Muted
                } else {
                    row.style
                };
                field(
                    grid,
                    y,
                    col,
                    column,
                    cell.text.as_deref().unwrap_or(cell.absent),
                    style,
                );
                col += column.width + 1;
            }
            if active {
                grid.reverse(y, 0, grid.size.columns);
            }
        }
    }
}

fn field(grid: &mut Grid, y: usize, x: usize, column: Column, value: &str, style: Style) {
    let text = clipped(value, column.width);
    let pad = if column.numeric {
        column.width.saturating_sub(text.chars().count())
    } else {
        0
    };
    grid.put(y, x + pad, &text, style);
}

fn key_bar<'a>(
    grid: &mut Grid,
    row: usize,
    labels: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> usize {
    let mut col = 1;
    for (key, label) in labels {
        if col + key.len() + 1 + label.len() > grid.size.columns {
            break;
        }
        grid.put(row, col, key, Style::Header);
        grid.reverse(row, col, key.len());
        grid.put(row, col + key.len() + 1, label, Style::Normal);
        col += key.len() + label.len() + 3;
    }
    col
}

fn selection_title(selection: &Selection) -> String {
    let Some(id) = selection.target.incarnation() else {
        return selection.label.clone();
    };
    let state = if selection.exit_observed() {
        " exited, still inspected"
    } else {
        match selection.presence {
            Presence::CoveredAbsent => " outside the current sample",
            Presence::Unknown => " freshness unknown",
            _ => "",
        }
    };
    format!("{} / inc {}{state}", selection.label, id.number)
}

fn detail(model: &Model) -> Vec<String> {
    let Some(selection) = &model.selection else {
        return vec!["Choose a row to inspect it.".into()];
    };
    let Some(id) = selection.target.incarnation() else {
        return vec!["Not known: this indicator has no exact holder identity.".into()];
    };
    let Ok(a) = &model.accounting else {
        return vec!["Not known: accounting sample unavailable.".into()];
    };
    if a.boot != Some(id.boot) {
        return vec!["Not known: accounting for this boot is unavailable.".into()];
    }
    let mut lines = Vec::new();
    if let Target::Resource(_, kind) = selection.target {
        if let Some(h) = a.holding(id, kind) {
            lines.extend([
                format!(
                    "Known: {} / {} / payer {}",
                    kind.name(),
                    class_name(h.class),
                    payer(h)
                ),
                format!(
                    "Blocking step: {}. Size {}.",
                    blocker(h.blocker),
                    bytes(h.charged_bytes)
                ),
            ]);
        } else {
            lines.push("Not known: holding absent from this sample. Settlement unknown.".into());
        }
    }
    if let Some(p) = a.process(id) {
        lines.extend([
            format!("{}  PID {}  {}  wait {}", p.name(), p.pid, p.state, p.wait),
            format!(
                "Memory  resident {}  charged {}  shared {}  allocated {}",
                bytes(p.memory.resident),
                bytes(p.memory.charged),
                bytes(p.memory.shared),
                bytes(p.memory.allocated)
            ),
            format!(
                "Account {}  Personality {}  Handles {}",
                p.account.map_or_else(|| "unbound".into(), account),
                p.personality.map_or_else(|| "unknown".into(), personality),
                p.handles
            ),
        ]);
        if let Some(parent) = p.parent {
            lines.push(format!("Parent inc {}", parent.number));
        } else if p.parent_pid_hint != 0 {
            lines.push(format!("Parent PID {} (hint)", p.parent_pid_hint));
        }
    } else {
        lines.push("No process row for this incarnation in the covered sample.".into());
    }
    lines
}

fn creation_grant(grant: CreationGrant) -> &'static str {
    match grant {
        CreationGrant::Kernel => "kernel",
        CreationGrant::Legacy => "legacy",
        CreationGrant::Accounted => "accounted",
    }
}

fn escrow_source(source: EscrowSource) -> String {
    match source {
        EscrowSource::Root { issue, remote } => {
            format!("{} root #{issue}", if remote { "remote" } else { "local" })
        }
        EscrowSource::Lease { slot, issue } => format!("parent lease {slot}/{issue}"),
    }
}

fn edge_summary(edge: Authority) -> String {
    match edge {
        Authority::Creation {
            grant,
            issue,
            creator,
        } => {
            let mut label = format!("{} creation #{issue}", creation_grant(grant));
            if let Some((_, inc)) = creator {
                label.push_str(&format!(" by inc {inc}"));
            }
            label
        }
        Authority::FsdEscrow {
            issue,
            issuer_pid,
            issuer_issue,
            ..
        } => {
            format!("FSD lease #{issue} from PID {issuer_pid} #{issuer_issue}")
        }
        Authority::KernelDevice { generation } => format!("kernel device grant #{generation}"),
    }
}

fn authority_lines(edge: Authority) -> Vec<String> {
    match edge {
        Authority::Creation {
            grant: CreationGrant::Kernel,
            issue,
            creator: None,
        } => {
            vec![format!(
                "Authority: kernel creation #{issue}. No delegating actor recorded."
            )]
        }
        Authority::Creation {
            grant,
            issue,
            creator,
        } => {
            let mut lines = vec![format!(
                "Authority: {} creation #{issue}",
                creation_grant(grant)
            )];
            lines.push(creator.map_or_else(
                || "Delegating actor unknown.".into(),
                |(pid, inc)| format!("Creator: PID {pid}, inc {inc}"),
            ));
            lines
        }
        Authority::FsdEscrow {
            issue,
            issuer_pid,
            issuer_issue,
            source_pid,
            source,
        } => vec![
            format!("Authority: FSD lease #{issue}, issuer PID {issuer_pid} #{issuer_issue}"),
            format!("Source: {}, actor PID {source_pid}", escrow_source(source)),
        ],
        Authority::KernelDevice { generation } => {
            vec![format!("Authority: kernel device grant #{generation}")]
        }
    }
}

fn question_lines(
    question: Question,
    answer: &Answer,
    table_tick: Option<u64>,
) -> Vec<(String, Style)> {
    let (finding, reason, tick) = match answer {
        Answer::Unavailable(reason) => (Finding::Unavailable, reason.trim_end_matches('.'), None),
        Answer::Exact(result) => (
            result.finding,
            "no exact item row in the covered read",
            result.observed_tick,
        ),
    };
    let mut lines: Vec<_> = match finding {
        Finding::Unavailable => vec![match question {
            Question::Why => format!("Cause undetermined: {reason}."),
            Question::Owe => format!("Obligation unknown: {reason}."),
            Question::Alibi => format!("Cannot exclude a cause: {reason}."),
            Question::Who => format!("Payer and authority unknown: {reason}."),
        }],
        Finding::Why {
            process_state,
            class,
            blocker: step,
        } => {
            let state = process_state.map_or_else(
                || class_name(Class::recorded(class)),
                absd_runtime::observation::state,
            );
            let mut lines = vec![format!("Observed state: {state}.")];
            if let Some(step) = step {
                lines.push(format!(
                    "Blocking step: {}.",
                    blocker(Blocker::recorded(step))
                ));
            }
            lines.push("Cause undetermined by this observation.".into());
            lines
        }
        Finding::Owe {
            class,
            blocker: step,
            charged_frames,
            frame_bytes,
        } => {
            let charge = bytes(charged_frames.and_then(|n| n.checked_mul(frame_bytes)));
            let mut lines = vec![format!(
                "Obligation: {}. Recorded charge {charge}.",
                class_name(Class::recorded(class))
            )];
            if let Some(step) = step {
                lines.push(format!("Still due: {}.", blocker(Blocker::recorded(step))));
            }
            lines
        }
        Finding::Alibi(Exclusion::NotExcluded) => {
            vec!["Exact item observed. Cannot exclude a cause.".into()]
        }
        Finding::Alibi(Exclusion::Excluded) => vec!["Provider recorded an exclusion.".into()],
        Finding::Who { payer, authority } => {
            let payer = match payer {
                ItemPayer::Process(id) => format!("process inc {}", id.number),
                ItemPayer::Provider(Payer::FsdAccount {
                    root_pid,
                    slot,
                    issue,
                }) => {
                    format!("FSD {slot}/{issue} (account PID {root_pid})")
                }
                ItemPayer::Provider(p) => provider(p),
            };
            let mut lines = vec![format!("Known payer: {payer}")];
            if let Some(edge) = authority {
                lines.extend(authority_lines(edge));
            } else {
                lines.push("Direct authority unknown for this item.".into());
            }
            lines
        }
    }
    .into_iter()
    .map(|line| (line, Style::Normal))
    .collect();
    let show_tick = |tick: Option<u64>| tick.map_or_else(|| "no source".into(), |n| n.to_string());
    lines.push((
        format!(
            "Evidence: item tick {}; table tick {}.",
            show_tick(tick),
            show_tick(table_tick)
        ),
        Style::Muted,
    ));
    lines
}

fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines: Vec<String> = vec![String::new()];
    for word in text.split_whitespace() {
        let last = lines.last_mut().unwrap();
        if last.is_empty() {
            *last = clipped(word, width);
        } else if last.len() + 1 + word.chars().count() <= width {
            last.push(' ');
            last.push_str(word);
        } else {
            lines.push(clipped(word, width));
        }
    }
    lines
}

impl Screen {
    fn tabs(&self, model: &Model) -> Vec<(View, String, Style)> {
        let n = model.custody().count();
        let known = model.accounting.as_ref().is_ok_and(|a| a.boot.is_some());
        View::ALL
            .into_iter()
            .enumerate()
            .map(|(i, view)| {
                let mut label = format!("{} {}", i + 1, view.name());
                let style = match view {
                    View::Custody if !known => {
                        label.push_str("(?)");
                        Style::Muted
                    }
                    View::Custody if n > 0 => {
                        label.push_str(&format!("({n}!)"));
                        Style::Warning
                    }
                    View::Pressure
                        if model.accounting.as_ref().is_ok_and(|a| {
                            a.holdings.iter().any(|h| {
                                h.class == Class::Unsettled
                                    && matches!(h.resource, Resource::UserDevice(_))
                            })
                        }) =>
                    {
                        label.push_str("(!)");
                        Style::Warning
                    }
                    View::Authority if model.rows(view, None, &self.settings).is_empty() => {
                        Style::Muted
                    }
                    _ => Style::Normal,
                };
                (view, label, style)
            })
            .collect()
    }

    fn breadcrumb(&self, model: &Model) -> String {
        let mut path = self.view.name().to_string();
        if let Some(resource) = self.resource {
            path.push_str(&format!(" > {} > Holders", resource.name()));
        }
        if let Some(selection) = &model.selection
            && matches!(self.panel, Some(Panel::Details | Panel::Query(_)))
            && (!matches!(selection.target, Target::Pressure(..)) || self.resource.is_none())
        {
            let label = selection.target.incarnation().map_or_else(
                || selection.label.clone(),
                |id| {
                    if self.previous_selection.is_some() && self.resource.is_some() {
                        format!("inc {}", id.number)
                    } else {
                        format!("{} (inc {})", selection.label, id.number)
                    }
                },
            );
            path.push_str(&format!(" > {label}"));
        }
        match self.panel {
            Some(Panel::Query(Question::Who)) if self.view == View::Authority => {
                path.push_str(" > Evidence")
            }
            Some(Panel::Query(q)) => path.push_str(&format!(" > {}", q.name())),
            _ => {}
        }
        path
    }

    fn meters(&self, grid: &mut Grid, model: &Model) {
        let Ok(a) = &model.accounting else { return };
        let mut cpu_rows = a.processes.iter().filter(|p| !p.exited).peekable();
        let cpu = if a.exact.is_none() && cpu_rows.peek().is_some() {
            cpu_rows.try_fold(0u64, |sum, p| sum.checked_add(p.cpu_tenths?))
        } else {
            None
        };
        let width = grid.size.columns.saturating_sub(2);
        let mut meters = Vec::new();
        let mut clipped_bar = false;
        if a.system
            && let Ok(f) = model.frames
        {
            let (text, style, hidden) = frame_meter(
                f,
                width
                    .saturating_sub(if cpu.is_some() { 46 } else { 20 })
                    .min(42),
            );
            clipped_bar = hidden;
            meters.push((format!("Frames {text}"), style));
        }
        if let Some(cpu) = cpu {
            meters.push((
                format!("CPU {} {}.{}%", meter(cpu, 1000, 12), cpu / 10, cpu % 10),
                heat(cpu, 1000),
            ));
        }
        if a.system
            && let Ok(c) = model.census
        {
            meters.push((
                format!("Handles {}  Pipes {}", c.handles, c.pipes),
                Style::Normal,
            ));
        }
        const HIDDEN: &str = "[+meters]";
        let required = meters
            .iter()
            .map(|(text, _)| text.len() + 3)
            .sum::<usize>()
            .saturating_sub(3);
        let needs_notice = clipped_bar || required > width;
        let end = if needs_notice {
            width - HIDDEN.len() - 2
        } else {
            width + 1
        };
        let mut col = 1;
        for (text, style) in meters {
            if col + text.len() <= end {
                grid.put(3, col, &text, style);
                col += text.len() + 3;
            }
        }
        if needs_notice {
            grid.put(3, width + 1 - HIDDEN.len(), HIDDEN, Style::Muted);
        }
    }

    fn header(&self, grid: &mut Grid, model: &Model) {
        let accounting = model.accounting.as_ref().ok();
        let count = model.custody().count();
        let exited = model
            .selection
            .as_ref()
            .filter(|s| s.exit_observed())
            .and_then(|s| s.target.incarnation());
        let verdict = match (accounting.filter(|a| a.boot.is_some()), exited, count) {
            (None, Some(id), _) => (
                format!("Exited inc {} | custody unknown", id.number),
                Style::Warning,
            ),
            (None, None, _) => ("Custody unknown".into(), Style::Warning),
            (Some(_), Some(id), 0) => (
                if grid.size.columns < 60 {
                    format!("Exited inc {}", id.number)
                } else {
                    format!("Inspecting exited inc {}", id.number)
                },
                Style::Warning,
            ),
            (Some(_), Some(id), n) => (
                if grid.size.columns < 60 {
                    format!("Exited inc {}", id.number)
                } else {
                    format!("Exited inc {} | ! {n} unsettled", id.number)
                },
                Style::Warning,
            ),
            (Some(_), None, n) if n > 0 => (format!("! {n} unsettled"), Style::Warning),
            (Some(a), None, _) if a.exact.is_some() => {
                (format!("Item query clear at tick {}", a.tick), Style::Muted)
            }
            (Some(a), None, _) => (
                format!("Nothing outstanding at tick {}", a.tick),
                Style::Good,
            ),
        };
        grid.put(0, 0, " ABSD TOP ", Style::Brand);
        let status = accounting.map_or_else(
            || "Read-only".into(),
            |a| {
                format!(
                    "up {}  boot {}  Read-only",
                    a.uptime_seconds.map_or_else(|| "?".into(), duration),
                    a.boot.map_or_else(|| "?".into(), short_boot),
                )
            },
        );
        let available = grid.size.columns.saturating_sub(12);
        let status_width = status.chars().count();
        let left_width = if status_width + verdict.0.len() + 2 <= available {
            grid.put(
                0,
                grid.size.columns - status_width - 1,
                &status,
                Style::Muted,
            );
            available - status_width - 2
        } else {
            available
        };
        grid.put(0, 12, &clipped(&verdict.0, left_width), verdict.1);

        let mut x = 1;
        for (view, label, style) in self.tabs(model) {
            grid.put(1, x, &label, style);
            if view == self.view {
                grid.reverse(1, x, label.len());
            }
            x += label.len() + 2;
        }
        let path = self.breadcrumb(model);
        note(grid, 2, &path, Style::Header);
        if let Some(a) = accounting {
            let scope = if a.system { "System" } else { "Account-local" };
            let col = grid.size.columns.saturating_sub(scope.len() + 1);
            if col > path.chars().count() + 2 {
                grid.put(2, col, scope, Style::Muted);
            }
        }
        if self.view == View::Processes {
            self.meters(grid, model);
        }
    }

    fn show(&mut self, panel: Panel) {
        self.panel = Some(panel);
        self.panel_offset = 0;
        self.answer = None;
    }

    fn panel_data(
        &mut self,
        model: &Model,
        queries: &impl ItemQueries,
    ) -> (String, Vec<(String, Style)>) {
        let plain = |lines: Vec<String>| lines.into_iter().map(|s| (s, Style::Normal)).collect();
        let title = model
            .selection
            .as_ref()
            .map_or_else(|| "Choose an item".into(), selection_title);
        match self.panel {
            Some(Panel::Help) => {
                (
                    "Help".into(),
                    plain(vec![
                "Selection follows boot and incarnation. x marks an exited item.".into(),
                "1-6 tabs. Up/Down or j/k selects. PgUp/PgDn, Home/End move.".into(),
                "Enter opens the displayed path. Esc, Left or Backspace goes back.".into(),
                "F1 / h / ? help. F10 / q quit. Mouse wheel scrolls. Click a tab.".into(),
                "Processes: F3 / search, F4 f \\ filter, F5 t tree, F6 < > sort, r reverse, c columns.".into(),
                "F follows selection. + is recorded parentage, ~ is a PID hint.".into(),
                "y why: what caused this? o owe: what still needs to settle?".into(),
                "a alibi: what can be ruled out? w who: whose authority?".into(),
                "!: unsettled or exhausted. Cyan/blue ~: reserved. ? unknown. - n/a.".into(),
                "Custody age: no age source. Size: ? if the charge is unmeasured.".into(),
                "Compact blockers: frames = return frames; escrow = retire FSD escrow.".into(),
                "Mappings = remove mappings; device = quiesce device; refused = successor refused.".into(),
                "CPU% needs two same-incarnation samples. Memory heat is relative to each column's peak in the filtered table.".into(),
                "Global frame, handle and pipe totals require Diagnostics READ. Pressure counts rows, not capacity by class.".into(),
                "[+meters] means some meters are hidden at this width.".into(),
                "System observation is read-only. Interactive changes can write your UI preferences.".into(),
                "Mono retains reverse selection, bold and dim. --dump prints a text grid.".into(),
                format!("Preferences: {}", Screen::config_path().map_or_else(
                    || "set ABSD_TOP_CONFIG to choose a file".into(), |path| path.display().to_string())),
            ]),
                )
            }
            Some(Panel::Columns) => (
                "Process columns".into(),
                plain(
                    PROCESS_COLUMNS
                        .iter()
                        .enumerate()
                        .map(|(i, c)| {
                            format!(
                                "{}  [{}] {}",
                                i + 1,
                                if self.settings.columns[i] { "x" } else { " " },
                                c.title
                            )
                        })
                        .collect(),
                ),
            ),
            Some(Panel::Filters) => (
                "Process filters".into(),
                vec![
                    (
                        format!(
                            "Account     {}  |  Enter cycles",
                            self.settings
                                .account
                                .map_or_else(|| "all visible".into(), |(_, a)| account(a))
                        ),
                        Style::Normal,
                    ),
                    (
                        format!(
                            "Personality {}  |  p cycles",
                            self.settings
                                .personality
                                .map_or_else(|| "all".into(), personality)
                        ),
                        Style::Normal,
                    ),
                    (
                        format!("Session disabled: {SESSION_FILTER_GAP}."),
                        Style::Muted,
                    ),
                    ("0 clears filters.".into(), Style::Muted),
                ],
            ),
            Some(Panel::Search) => (
                format!("/ {}", self.settings.search),
                plain(vec![
                    "Match process name, PID or incarnation. Enter keeps the search.".into(),
                ]),
            ),
            Some(Panel::Details) => (title, plain(detail(model))),
            Some(Panel::Query(q)) => {
                let table_tick = if self.view == View::Services {
                    model.services.as_ref().ok().map(|s| s.sampled_tick)
                } else {
                    model.accounting.as_ref().ok().map(|a| a.tick)
                };
                let answer = self.answer.get_or_insert_with(|| {
                    model.ask(queries, q).unwrap_or(Answer::Unavailable("choose an item first"))
                });
                (format!("{} / {title}", q.name()), question_lines(q, answer, table_tick))
            }
            None if self.view == View::Custody => {
                let holding = model
                    .selection
                    .as_ref()
                    .zip(model.accounting.as_ref().ok())
                    .and_then(|(s, a)| match s.target {
                        Target::Resource(id, kind) => a.holding(id, kind),
                        _ => None,
                    });
                let title = holding.map_or(title, |h| holding_owner(model, h));
                (title, plain(detail(model).into_iter().take(2).collect()))
            }
            None => (title, plain(detail(model).into_iter().take(2).collect())),
        }
    }

    fn footer(&self, grid: &mut Grid, row: usize) {
        let actions: &[(&str, &str)] = match self.panel {
            Some(Panel::Search) => &[("Enter", "Keep"), ("Esc", "Cancel")],
            Some(Panel::Columns) => &[("1-9", "Toggle"), ("Esc", "Back")],
            Some(Panel::Filters) => &[
                ("Enter", "Account"),
                ("p", "Personality"),
                ("0", "Clear"),
                ("Esc", "Back"),
            ],
            Some(Panel::Help) => &[("Esc", "Back"), ("F10", "Quit")],
            Some(Panel::Query(_)) => &[
                ("y", "Why"),
                ("o", "Owe"),
                ("a", "Alibi"),
                ("w", "Who"),
                ("Esc", "Back"),
            ],
            Some(Panel::Details) => &[
                ("Enter", "Holder"),
                ("y", "Why"),
                ("o", "Owe"),
                ("a", "Alibi"),
                ("w", "Who"),
                ("Esc", "Back"),
            ],
            None => match (self.view, self.resource) {
                (View::Processes, _) => &[
                    ("F3", "/ Search"),
                    ("F4", "Filter"),
                    ("F5", "Tree"),
                    ("F6", "Sort"),
                    ("c", "Cols"),
                    ("F", "Follow"),
                    ("Enter", "Details"),
                ],
                (View::Pressure, None) => &[("Enter", "Holders")],
                (View::Authority, _) => &[("Enter", "Authority")],
                _ => &[("Enter", "Details")],
            },
        };
        key_bar(grid, row, actions.iter().copied());
    }

    pub fn render(&mut self, model: &Model, queries: &impl ItemQueries, size: Size) -> Grid {
        let mut grid = Grid::new(size);
        if size.columns < 44 || size.rows < 12 {
            grid.line(0, "Enlarge terminal (44x12)", Style::Warning);
            return grid;
        }
        self.header(&mut grid, model);
        let table_start = if self.view == View::Processes { 5 } else { 4 };
        let table = self.table(model, size.columns);
        let row_count = table.rows.len();
        let (title, panel_lines) = self.panel_data(model, queries);
        let footer_rows = if self.panel.is_none() { 2 } else { 1 };
        let end = size.rows - footer_rows;
        let min_panel_start = table_start + 2;
        let max_panel = end.saturating_sub(min_panel_start);
        let width = size.columns - 4;
        let panel_lines: Vec<_> = panel_lines
            .into_iter()
            .flat_map(|(text, style)| {
                wrap(&text, width)
                    .into_iter()
                    .map(move |line| (line, style))
            })
            .collect();
        let panel_rows = (panel_lines.len() + 1).min(max_panel);
        let panel_start = if self.panel.is_some() {
            end.saturating_sub(panel_rows.max(2))
        } else {
            (table_start + 1 + row_count).clamp(
                min_panel_start,
                end.saturating_sub(panel_rows).max(min_panel_start),
            )
        };
        self.draw_table(&mut grid, model, table, table_start, panel_start);
        if let Err(reason) = &model.accounting {
            note(&mut grid, table_start + 1, reason, Style::Warning);
        }
        if self.panel.is_none() {
            let keys = [
                ("y", "Why"),
                ("o", "Owe"),
                ("a", "Alibi"),
                ("w", "Who"),
                ("F1", "Help"),
                ("F10", "Quit"),
            ];
            let x = key_bar(&mut grid, end, keys);
            if self.view == View::Processes {
                let follow = if self.follow {
                    model
                        .selection
                        .as_ref()
                        .and_then(|s| s.target.incarnation().map(|id| (s, id)))
                        .map_or_else(
                            || "Follow on".into(),
                            |(s, id)| {
                                format!(
                                    "Following inc {}{}",
                                    id.number,
                                    if s.presence == Presence::Exited {
                                        " (exited)"
                                    } else {
                                        ""
                                    }
                                )
                            },
                        )
                } else {
                    "Follow off".into()
                };
                let status = format!(
                    "{follow}{}{}",
                    if self.settings.tree { "  |  Tree" } else { "" },
                    if self.settings.search.is_empty() {
                        String::new()
                    } else {
                        format!("  |  / {}", self.settings.search)
                    }
                );
                let available = size.columns.saturating_sub(x + 1);
                // Give the active search priority when the footer is narrow.
                let status =
                    if !self.settings.search.is_empty() && status.chars().count() > available {
                        format!("/ {}  |  {follow}", self.settings.search)
                    } else {
                        status
                    };
                grid.put(end, x, &clipped(&status, available), Style::Muted);
            }
        }
        if let Some(warning) = self.config_notice {
            note(&mut grid, table_start - 1, warning, Style::Warning);
        }
        if self.panel.is_some() || model.selection.is_some() {
            note(&mut grid, panel_start, &title, Style::Header);
        }
        let capacity = end
            .saturating_sub(panel_start + 1)
            .min(panel_rows.saturating_sub(1));
        self.panel_offset = self
            .panel_offset
            .min(panel_lines.len().saturating_sub(capacity));
        for (i, (line, style)) in panel_lines
            .into_iter()
            .skip(self.panel_offset)
            .take(capacity)
            .enumerate()
        {
            grid.put(panel_start + 1 + i, 2, &line, style);
        }
        self.footer(&mut grid, size.rows - 1);
        grid
    }

    pub fn refreshed(&mut self) {
        self.answer = None;
    }

    pub fn select_initial(&self, model: &mut Model) {
        if model.selection.is_none() {
            model.move_selection(self.view, self.resource, &self.settings, Move::First);
        }
    }

    pub(super) fn switch_view(&mut self, view: View) {
        self.view = view;
        self.resource = None;
        self.offset = 0;
        self.panel = None;
        self.previous_selection = None;
    }

    fn back(&mut self, model: &mut Model) {
        if self.panel == Some(Panel::Search) {
            self.settings.search.clone_from(&self.search_before);
        }
        if matches!(self.panel, Some(Panel::Query(_))) && self.query_from_details {
            self.query_from_details = false;
            self.show(Panel::Details);
            return;
        }
        if self.panel == Some(Panel::Details)
            && let Some(previous) = self.previous_selection.take()
        {
            model.restore_selection(previous);
            return;
        }
        if self.panel.take().is_some() {
            return;
        }
        if let Some(resource) = self.resource.take() {
            let target = Target::Pressure(
                model.accounting.as_ref().ok().and_then(|a| a.boot),
                resource,
            );
            model.select(target, resource.name().into());
            self.offset = 0;
        }
    }

    fn cycle_sort(&mut self, size: Size, backwards: bool) {
        let mut enabled: Vec<_> = ProcessColumn::ALL
            .into_iter()
            .filter(|column| self.settings.columns[column.index()])
            .collect();
        if enabled.is_empty() {
            enabled.push(ProcessColumn::Pid);
        }
        // Keep the sort key visible on the ordinary 80-column terminal.
        let mut used = 15;
        enabled.retain(|c| {
            used += PROCESS_COLUMNS[c.index()].width + 1;
            used < size.columns.saturating_sub(4)
        });
        if let Some(first) = enabled.first().copied() {
            let next = enabled
                .iter()
                .position(|&c| c == self.settings.sort)
                .map_or(first, |i| {
                    let step = if backwards { enabled.len() - 1 } else { 1 };
                    enabled[(i + step) % enabled.len()]
                });
            self.settings.sort = next;
            self.settings.descending = matches!(
                next,
                ProcessColumn::Cpu
                    | ProcessColumn::Resident
                    | ProcessColumn::Charged
                    | ProcessColumn::Shared
                    | ProcessColumn::Allocated
            );
        }
    }

    pub fn key(&mut self, model: &mut Model, size: Size, key: Key) -> bool {
        if key == Key::Quit {
            return false;
        }
        if self.panel == Some(Panel::Search) {
            match key {
                Key::Char(ch) if self.settings.search.len() < 80 => {
                    self.settings.search.push(char::from(ch))
                }
                Key::Backspace => {
                    self.settings.search.pop();
                }
                Key::Enter => self.panel = None,
                Key::Back => self.back(model),
                _ => {}
            }
            self.offset = 0;
            return true;
        }
        if key == Key::Char(b'q') {
            return false;
        }
        if matches!(key, Key::Back | Key::Backspace) {
            self.back(model);
            return true;
        }
        if matches!(key, Key::Help | Key::Char(b'h' | b'?')) {
            if self.panel == Some(Panel::Help) {
                self.panel = None;
            } else {
                self.show(Panel::Help);
            }
            return true;
        }
        if matches!(self.panel, None | Some(Panel::Details | Panel::Query(_))) {
            let question = match key {
                Key::Char(b'y') => Some(Question::Why),
                Key::Char(b'o') => Some(Question::Owe),
                Key::Char(b'a') => Some(Question::Alibi),
                Key::Char(b'w') => Some(Question::Who),
                _ => None,
            };
            if let Some(question) = question {
                if !matches!(self.panel, Some(Panel::Query(_))) {
                    self.query_from_details = self.panel == Some(Panel::Details);
                }
                self.show(Panel::Query(question));
                return true;
            }
        }
        if let Some(panel) = self.panel {
            match (panel, key) {
                (Panel::Columns, Key::Char(n @ b'1'..=b'9')) => {
                    let col = usize::from(n - b'1');
                    self.settings.columns[col] = !self.settings.columns[col];
                    if !self.settings.columns[self.settings.sort.index()] {
                        self.cycle_sort(size, false);
                    }
                }
                (Panel::Filters, Key::Char(b'0')) => {
                    self.settings.account = None;
                    self.settings.personality = None;
                }
                (Panel::Filters, Key::Enter) => {
                    self.settings.account = model
                        .accounts()
                        .into_iter()
                        .find(|a| self.settings.account.is_none_or(|old| *a > old));
                }
                (Panel::Filters, Key::Char(b'p')) => {
                    self.settings.personality = model
                        .personalities()
                        .into_iter()
                        .find(|p| self.settings.personality.is_none_or(|old| *p > old));
                }
                (Panel::Details, Key::Enter) => {
                    if let Some(s) = &model.selection
                        && let Target::Resource(id, _) = s.target
                    {
                        self.previous_selection = Some(s.clone());
                        model.select(Target::Process(id), "Holder".into());
                    }
                }
                (_, Key::Down | Key::PageDown | Key::Mouse { button: 65, .. }) => {
                    self.panel_offset += 1
                }
                (_, Key::Up | Key::PageUp | Key::Mouse { button: 64, .. }) => {
                    self.panel_offset = self.panel_offset.saturating_sub(1)
                }
                _ => {}
            }
            return true;
        }
        if let Key::Char(n @ b'1'..=b'6') = key {
            self.switch_view(View::ALL[usize::from(n - b'1')]);
            return true;
        }
        if let Key::Mouse {
            button: 0,
            col,
            row: 1,
        } = key
        {
            let mut start = 1;
            for (view, label, _) in self.tabs(model) {
                if (start..start + label.len()).contains(&col) {
                    self.switch_view(view);
                    break;
                }
                start += label.len() + 2;
            }
            return true;
        }
        let page = size.rows.saturating_sub(12).max(1);
        let movement = match key {
            Key::Up | Key::Char(b'k') | Key::Mouse { button: 64, .. } => Some(Move::Up),
            Key::Down | Key::Char(b'j') | Key::Mouse { button: 65, .. } => Some(Move::Down),
            Key::PageUp => Some(Move::PageUp(page)),
            Key::PageDown => Some(Move::PageDown(page)),
            Key::Home | Key::Char(b'g') => Some(Move::First),
            Key::End | Key::Char(b'G') => Some(Move::Last),
            _ => None,
        };
        if let Some(movement) = movement {
            model.move_selection(self.view, self.resource, &self.settings, movement);
            if !self.follow {
                self.offset = match movement {
                    Move::Up => self.offset.saturating_sub(1),
                    Move::Down => self.offset + 1,
                    Move::PageUp(n) => self.offset.saturating_sub(n),
                    Move::PageDown(n) => self.offset + n,
                    Move::First => 0,
                    Move::Last => usize::MAX / 2,
                };
            }
            return true;
        }
        match key {
            Key::Char(b'F') => self.follow = !self.follow,
            Key::Tree | Key::Char(b't') if self.view == View::Processes => {
                self.settings.tree = !self.settings.tree
            }
            Key::Char(b'c') if self.view == View::Processes => self.show(Panel::Columns),
            Key::Filter | Key::Char(b'f' | b'\\') if self.view == View::Processes => {
                self.show(Panel::Filters)
            }
            Key::Search | Key::Char(b'/') if self.view == View::Processes => {
                self.search_before.clone_from(&self.settings.search);
                self.show(Panel::Search);
            }
            Key::Sort | Key::Char(b'<' | b'>') if self.view == View::Processes => {
                self.cycle_sort(size, key == Key::Char(b'<'))
            }
            Key::Char(b'r') if self.view == View::Processes => {
                self.settings.descending = !self.settings.descending
            }
            Key::Enter if self.view == View::Pressure && self.resource.is_none() => {
                if !matches!(
                    model.selection.as_ref().map(|s| s.target),
                    Some(Target::Pressure(..))
                ) {
                    model.move_selection(self.view, None, &self.settings, Move::First);
                }
                if let Some(Target::Pressure(_, kind)) = model.selection.as_ref().map(|s| s.target)
                {
                    self.resource = Some(kind);
                    self.offset = 0;
                    model.move_selection(self.view, self.resource, &self.settings, Move::First);
                }
            }
            Key::Enter if self.view == View::Authority => {
                if !model
                    .rows(self.view, None, &self.settings)
                    .iter()
                    .any(|row| {
                        row.target().is_some()
                            && row.target() == model.selection.as_ref().map(|s| s.target)
                    })
                {
                    model.move_selection(self.view, None, &self.settings, Move::First);
                }
                self.query_from_details = false;
                self.show(Panel::Query(Question::Who));
            }
            Key::Enter => {
                self.select_initial(model);
                self.show(Panel::Details);
            }
            _ => {}
        }
        true
    }

    pub fn preferences(&self) -> String {
        let settings = &self.settings;
        let columns: String = settings
            .columns
            .iter()
            .map(|&enabled| if enabled { '1' } else { '0' })
            .collect();
        let personality = settings
            .personality
            .map_or_else(|| "-".into(), |p| p.to_string());
        format!(
            "1 {columns} {} {} {} {personality}\n",
            settings.sort.index(),
            u8::from(settings.descending),
            u8::from(settings.tree)
        )
    }

    // The pinned toolchain admits the custom ABSD OS in the target JSON.
    #[allow(unexpected_cfgs)]
    pub fn config_path() -> Option<PathBuf> {
        if let Some(path) = std::env::var_os("ABSD_TOP_CONFIG") {
            return Some(PathBuf::from(path));
        }
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|home| home.is_absolute() && home != Path::new("/"));
        // The current ABSD operator shell starts in /, with preferences
        // writable through its existing /home/operator mount.
        let home =
            home.or_else(|| cfg!(target_os = "absd").then(|| PathBuf::from("/home/operator")))?;
        Some(home.join(".absd-top.conf"))
    }

    pub fn load_preferences(&mut self, path: &Path) {
        use std::io::Read;
        let mut text = String::new();
        match std::fs::File::open(path).and_then(|file| file.take(257).read_to_string(&mut text)) {
            Ok(n) if n <= 256 && self.parse_preferences(&text).is_some() => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => self.config_notice = Some("Preferences could not be read. Defaults in use."),
        }
    }

    fn parse_preferences(&mut self, text: &str) -> Option<()> {
        let fields: Vec<_> = text.split_whitespace().collect();
        let ["1", columns, sort, direction, tree, personality] = fields.as_slice() else {
            return None;
        };
        let sort = *ProcessColumn::ALL.get(sort.parse::<usize>().ok()?)?;
        let flag = |s: &str| match s {
            "0" => Some(false),
            "1" => Some(true),
            _ => None,
        };
        let (descending, tree) = (flag(direction)?, flag(tree)?);
        let personality = if *personality == "-" {
            None
        } else {
            Some(personality.parse().ok()?)
        };
        if columns.len() != ProcessColumn::ALL.len()
            || !columns.bytes().all(|b| matches!(b, b'0' | b'1'))
        {
            return None;
        }
        let columns = std::array::from_fn(|i| columns.as_bytes()[i] == b'1');
        self.settings = ProcessView {
            columns,
            sort,
            descending,
            tree,
            personality,
            ..ProcessView::default()
        };
        Some(())
    }

    pub fn save_preferences(&mut self, path: &Path, preferences: &str) {
        use std::io::Write;
        let temporary = path.with_extension(format!(
            "absd-top-{}-{}.tmp",
            std::process::id(),
            absd_runtime::ticks()
        ));
        let result = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)
            .and_then(|mut file| {
                let result = file.write_all(preferences.as_bytes());
                drop(file);
                let result = result.and_then(|()| std::fs::rename(&temporary, path));
                if result.is_err() {
                    let _ = std::fs::remove_file(&temporary);
                }
                result
            });
        self.config_notice = if result.is_err() {
            Some("Preferences could not be saved.")
        } else {
            None
        };
    }
}
