#pragma once

#include <windows.h>
#include <commctrl.h>

namespace AdminAppearance {
constexpr COLORREF canvas = RGB(245, 241, 234);
constexpr COLORREF paper = RGB(255, 253, 249);
constexpr COLORREF ink = RGB(43, 36, 31);
constexpr COLORREF muted = RGB(109, 96, 83);
constexpr COLORREF accent = RGB(155, 75, 48);
constexpr COLORREF primaryBorder = RGB(191, 158, 136);
constexpr COLORREF primaryHover = RGB(239, 219, 205);
constexpr COLORREF accentTint = RGB(246, 230, 218);
constexpr COLORREF rule = RGB(225, 215, 202);
constexpr COLORREF header = RGB(244, 238, 230);
constexpr COLORREF alternate = RGB(250, 247, 242);

inline bool enabled() {
    HIGHCONTRASTW contrast{};
    contrast.cbSize = sizeof(contrast);
    return SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof(contrast), &contrast, 0) &&
        (contrast.dwFlags & HCF_HIGHCONTRASTON) == 0;
}

inline HBRUSH backgroundBrush(bool onPaper = false) {
    struct Brushes {
        HBRUSH canvasBrush = CreateSolidBrush(canvas);
        HBRUSH paperBrush = CreateSolidBrush(paper);
        ~Brushes() {
            DeleteObject(canvasBrush);
            DeleteObject(paperBrush);
        }
    };
    static Brushes brushes;
    return onPaper ? brushes.paperBrush : brushes.canvasBrush;
}

inline LRESULT controlColors(HDC dc, bool onPaper, COLORREF text = ink) {
    SetBkMode(dc, OPAQUE);
    SetBkColor(dc, onPaper ? paper : canvas);
    SetTextColor(dc, text);
    return reinterpret_cast<LRESULT>(backgroundBrush(onPaper));
}

inline void styleList(HWND list) {
    if (!list) return;
    const bool themed = enabled();
    ListView_SetBkColor(list, themed ? paper : GetSysColor(COLOR_WINDOW));
    ListView_SetTextBkColor(list, themed ? paper : GetSysColor(COLOR_WINDOW));
    ListView_SetTextColor(list, themed ? ink : GetSysColor(COLOR_WINDOWTEXT));
    InvalidateRect(list, nullptr, TRUE);
}

inline LRESULT drawRows(NMLVCUSTOMDRAW& draw) {
    if (draw.nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
    if (draw.nmcd.dwDrawStage == CDDS_ITEMPREPAINT && draw.dwItemType == LVCDI_ITEM) {
        // Leave Windows' selection and focus rendering in place.
        if ((draw.nmcd.uItemState & (CDIS_SELECTED | CDIS_FOCUS)) == 0) {
            draw.clrText = ink;
            draw.clrTextBk = draw.nmcd.dwItemSpec % 2 == 0 ? paper : alternate;
        }
    }
    return CDRF_DODEFAULT;
}

inline bool drawButton(NMCUSTOMDRAW& draw, bool primary) {
    wchar_t className[16]{};
    if (!GetClassNameW(draw.hdr.hwndFrom, className, 16) || lstrcmpiW(className, L"Button") != 0)
        return false;
    const LONG_PTR type = GetWindowLongPtrW(draw.hdr.hwndFrom, GWL_STYLE) & BS_TYPEMASK;
    if ((type != BS_PUSHBUTTON && type != BS_DEFPUSHBUTTON) || draw.dwDrawStage != CDDS_PREPAINT)
        return false;

    const bool disabled = !IsWindowEnabled(draw.hdr.hwndFrom);
    const bool hot = (draw.uItemState & CDIS_HOT) != 0;
    const bool pressed = (draw.uItemState & CDIS_SELECTED) != 0;
    const COLORREF face = disabled ? header : primary ? (pressed || hot ? primaryHover : accentTint) :
        pressed || hot ? accentTint : paper;
    const COLORREF border = primary && !disabled ? primaryBorder : type == BS_DEFPUSHBUTTON && !disabled ? accent : rule;
    FillRect(draw.hdc, &draw.rc, backgroundBrush());

    HBRUSH fill = CreateSolidBrush(face);
    HPEN pen = CreatePen(PS_SOLID, 1, border);
    if (!fill || !pen) {
        if (fill) DeleteObject(fill);
        if (pen) DeleteObject(pen);
        return false;
    }
    const int saved = SaveDC(draw.hdc);
    if (!saved) {
        DeleteObject(fill);
        DeleteObject(pen);
        return false;
    }
    SelectObject(draw.hdc, fill);
    SelectObject(draw.hdc, pen);
    RoundRect(draw.hdc, draw.rc.left, draw.rc.top, draw.rc.right, draw.rc.bottom, 9, 9);
    const auto font = reinterpret_cast<HFONT>(SendMessageW(draw.hdr.hwndFrom, WM_GETFONT, 0, 0));
    if (font) SelectObject(draw.hdc, font);
    SetBkMode(draw.hdc, TRANSPARENT);
    SetTextColor(draw.hdc, disabled ? muted : ink);
    wchar_t caption[256]{};
    GetWindowTextW(draw.hdr.hwndFrom, caption, 256);
    RECT text = draw.rc;
    InflateRect(&text, -5, 0);
    UINT format = DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS;
    if (SendMessageW(draw.hdr.hwndFrom, WM_QUERYUISTATE, 0, 0) & UISF_HIDEACCEL) format |= DT_HIDEPREFIX;
    DrawTextW(draw.hdc, caption, -1, &text, format);
    if ((draw.uItemState & CDIS_FOCUS) &&
        !(SendMessageW(draw.hdr.hwndFrom, WM_QUERYUISTATE, 0, 0) & UISF_HIDEFOCUS)) {
        RECT focus = draw.rc;
        InflateRect(&focus, -4, -4);
        DrawFocusRect(draw.hdc, &focus);
    }
    RestoreDC(draw.hdc, saved);
    DeleteObject(fill);
    DeleteObject(pen);
    return true;
}

inline bool paintDialogMessage(HWND dialog, UINT message, WPARAM wParam, LPARAM lParam,
    HWND list, int primaryId, INT_PTR& result) {
    if (message == WM_CTLCOLORDLG || message == WM_CTLCOLORSTATIC || message == WM_CTLCOLOREDIT ||
            message == WM_CTLCOLORLISTBOX) {
        if (!enabled()) return false;
        result = controlColors(reinterpret_cast<HDC>(wParam), message == WM_CTLCOLOREDIT || message == WM_CTLCOLORLISTBOX);
        return true;
    }
    if (message != WM_NOTIFY || !lParam) return false;
    auto& draw = *reinterpret_cast<NMCUSTOMDRAW*>(lParam);
    if (draw.hdr.code != NM_CUSTOMDRAW || !enabled()) return false;
    LRESULT drawing = CDRF_DODEFAULT;
    if (list && draw.hdr.hwndFrom == list) drawing = drawRows(*reinterpret_cast<NMLVCUSTOMDRAW*>(lParam));
    else if (drawButton(draw, static_cast<int>(draw.hdr.idFrom) == primaryId)) drawing = CDRF_SKIPDEFAULT;
    else return false;
    SetWindowLongPtrW(dialog, DWLP_MSGRESULT, drawing);
    result = TRUE;
    return true;
}
}
