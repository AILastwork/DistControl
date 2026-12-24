using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace DistControl.CentralAdmin
{
    internal static class ConsoleAppearance
    {
        internal static readonly Color Canvas = Color.FromArgb(245, 241, 234);
        internal static readonly Color Paper = Color.FromArgb(255, 253, 249);
        internal static readonly Color Ink = Color.FromArgb(43, 36, 31);
        internal static readonly Color Muted = Color.FromArgb(109, 96, 83);
        internal static readonly Color Accent = Color.FromArgb(127, 82, 60);
        internal static readonly Color PrimaryBorder = Color.FromArgb(191, 158, 136);
        internal static readonly Color PrimaryFill = Color.FromArgb(240, 232, 219);
        internal static readonly Color PrimaryHover = Color.FromArgb(234, 224, 208);
        internal static readonly Color ErrorInk = Color.FromArgb(120, 69, 53);
        internal static readonly Color AccentTint = Color.FromArgb(246, 230, 218);
        internal static readonly Color Rule = Color.FromArgb(225, 215, 202);
        internal static readonly Color Hover = Color.FromArgb(239, 232, 223);
        internal static readonly Color Header = Color.FromArgb(244, 238, 230);
        internal static readonly Color Alternate = Color.FromArgb(250, 247, 242);
        internal static readonly Color Positive = Color.FromArgb(38, 106, 89);
        internal static readonly Color PositiveTint = Color.FromArgb(233, 244, 237);
        internal static readonly Color NegativeTint = Color.FromArgb(248, 236, 229);

        internal static bool Enabled { get { return !SystemInformation.HighContrast; } }

        internal static Color Use(Color color, Color systemColor)
        {
            return Enabled ? color : systemColor;
        }

        private static GraphicsPath RoundedPath(Rectangle rect, int radius)
        {
            int diameter = Math.Max(1, Math.Min(radius * 2, Math.Min(rect.Width, rect.Height)));
            var path = new GraphicsPath();
            path.AddArc(rect.Left, rect.Top, diameter, diameter, 180, 90);
            path.AddArc(rect.Right - diameter, rect.Top, diameter, diameter, 270, 90);
            path.AddArc(rect.Right - diameter, rect.Bottom - diameter, diameter, diameter, 0, 90);
            path.AddArc(rect.Left, rect.Bottom - diameter, diameter, diameter, 90, 90);
            path.CloseFigure();
            return path;
        }

        internal sealed class Card : Panel
        {
            internal Card()
            {
                DoubleBuffered = true;
                BackColor = Use(Paper, SystemColors.Window);
            }

            protected override void OnPaintBackground(PaintEventArgs e)
            {
                if (!ConsoleAppearance.Enabled || ClientSize.Width < 3 || ClientSize.Height < 3)
                {
                    base.OnPaintBackground(e);
                    return;
                }
                e.Graphics.Clear(Parent == null ? Canvas : Parent.BackColor);
                e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                using (var path = RoundedPath(new Rectangle(0, 0, Width - 1, Height - 1), 11))
                using (var fill = new SolidBrush(Paper))
                using (var border = new Pen(Rule))
                {
                    e.Graphics.FillPath(fill, path);
                    e.Graphics.DrawPath(border, path);
                }
            }

            protected override void OnResize(EventArgs eventArgs)
            {
                base.OnResize(eventArgs);
                Invalidate();
            }
        }

        internal sealed class NavigationButton : Button
        {
            private bool selected;
            private bool hot;

            internal bool Selected
            {
                get { return selected; }
                set { selected = value; Invalidate(); }
            }

            internal NavigationButton()
            {
                FlatStyle = FlatStyle.Flat;
                FlatAppearance.BorderSize = 0;
                DoubleBuffered = true;
            }

            protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e); hot = true; Invalidate(); }
            protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); hot = false; Invalidate(); }

            protected override void OnPaint(PaintEventArgs e)
            {
                if (!ConsoleAppearance.Enabled || ClientSize.Width < 3 || ClientSize.Height < 3)
                {
                    base.OnPaint(e);
                    return;
                }
                e.Graphics.Clear(Paper);
                if (selected || hot)
                {
                    e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                    using (var path = RoundedPath(new Rectangle(0, 0, Width - 1, Height - 1), 8))
                    using (var brush = new SolidBrush(selected ? AccentTint : Hover))
                        e.Graphics.FillPath(brush, path);
                }
                var label = new Rectangle(12, 0, Width - 20, Height);
                TextRenderer.DrawText(e.Graphics, Text, Font, label, selected ? Accent : Ink,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
                if (Focused && ShowFocusCues)
                    ControlPaint.DrawFocusRectangle(e.Graphics, Rectangle.Inflate(ClientRectangle, -4, -4));
            }
        }

        internal sealed class MetricButton : Button
        {
            private readonly Font countFont = new Font("Georgia", 24F, FontStyle.Regular);
            private int? count;
            private bool hot;

            internal MetricButton(string caption)
            {
                AccessibleName = caption;
                SetCount(null);
                FlatStyle = FlatStyle.Flat;
                DoubleBuffered = true;
            }

            internal void SetCount(int? value)
            {
                count = value;
                Text = AccessibleName + "\r\n" + (count.HasValue ? count.Value.ToString() : "—");
                AccessibleDescription = count.HasValue ? count.Value.ToString() : "";
                Enabled = count.HasValue;
                Invalidate();
            }

            protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e); hot = true; Invalidate(); }
            protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); hot = false; Invalidate(); }

            protected override void OnPaint(PaintEventArgs e)
            {
                if (!ConsoleAppearance.Enabled || ClientSize.Width < 3 || ClientSize.Height < 3)
                {
                    base.OnPaint(e);
                    return;
                }
                e.Graphics.Clear(Parent == null ? Canvas : Parent.BackColor);
                e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                using (var path = RoundedPath(new Rectangle(0, 0, Width - 1, Height - 1), 11))
                using (var fill = new SolidBrush(hot && Enabled ? AccentTint : Paper))
                using (var border = new Pen(hot && Enabled ? Accent : Rule))
                {
                    e.Graphics.FillPath(fill, path);
                    e.Graphics.DrawPath(border, path);
                }
                var caption = new Rectangle(14, 9, Width - 27, Math.Max(22, Height / 3));
                var value = new Rectangle(12, caption.Bottom, Width - 27, Math.Max(1, Height - caption.Bottom - 5));
                TextRenderer.DrawText(e.Graphics, AccessibleName, Font, caption, Muted,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
                TextRenderer.DrawText(e.Graphics, count.HasValue ? count.Value.ToString() : "—", countFont, value, Ink,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter);
                if (Focused && ShowFocusCues)
                    ControlPaint.DrawFocusRectangle(e.Graphics, Rectangle.Inflate(ClientRectangle, -5, -5));
            }

            protected override void Dispose(bool disposing)
            {
                if (disposing) countFont.Dispose();
                base.Dispose(disposing);
            }
        }

        internal sealed class PrimaryButton : Button
        {
            private readonly bool secondary;

            internal PrimaryButton(bool secondary = false)
            {
                this.secondary = secondary;
                Height = 29;
                if (!ConsoleAppearance.Enabled) return;
                FlatStyle = FlatStyle.Flat;
                FlatAppearance.MouseOverBackColor = PrimaryHover;
                FlatAppearance.MouseDownBackColor = Hover;
                UseVisualStyleBackColor = false;
                ApplyState();
            }

            protected override void OnEnabledChanged(EventArgs e)
            {
                base.OnEnabledChanged(e);
                if (ConsoleAppearance.Enabled) ApplyState();
            }

            private void ApplyState()
            {
                FlatAppearance.BorderColor = Enabled && !secondary ? PrimaryBorder : Rule;
                BackColor = !Enabled ? Header : secondary ? Paper : PrimaryFill;
                ForeColor = Enabled ? Ink : Muted;
            }
        }

        internal static void Apply(Control control)
        {
            if (!Enabled) return;
            var field = control as TextBox;
            var tabs = control as TabControl;
            var button = control as Button;
            if (control is Form || control is TabPage)
            {
                control.BackColor = Canvas;
                control.ForeColor = Ink;
                if (control is TabPage) ((TabPage)control).UseVisualStyleBackColor = false;
            }
            else if (control is ToolStrip)
            {
                control.BackColor = Paper;
                control.ForeColor = Ink;
                ((ToolStrip)control).Renderer = new WarmStripRenderer();
            }
            else if (field != null)
            {
                field.BorderStyle = BorderStyle.FixedSingle;
                field.BackColor = field.ReadOnly ? Header : Paper;
                field.ForeColor = Ink;
            }
            else if (control is ComboBox || control is ListBox)
            {
                control.BackColor = Paper;
                control.ForeColor = Ink;
            }
            else if (button != null && !(button is PrimaryButton) &&
                !(button is MetricButton) && !(button is NavigationButton))
            {
                button.FlatStyle = FlatStyle.Flat;
                button.FlatAppearance.BorderColor = Rule;
                button.FlatAppearance.MouseOverBackColor = AccentTint;
                button.FlatAppearance.MouseDownBackColor = Hover;
                button.UseVisualStyleBackColor = false;
                button.BackColor = Paper;
                button.ForeColor = Ink;
            }
            else if (tabs != null)
            {
                tabs.DrawMode = TabDrawMode.OwnerDrawFixed;
                tabs.Padding = new Point(12, 6);
                tabs.ItemSize = new Size(tabs.ItemSize.Width, 32);
                tabs.DrawItem += DrawTab;
            }
            if (control is DataGridView) return;
            foreach (Control child in control.Controls) Apply(child);
        }

        private static void DrawTab(object sender, DrawItemEventArgs e)
        {
            var tabs = (TabControl)sender;
            if (e.Index < 0 || e.Index >= tabs.TabCount) return;
            bool selected = e.Index == tabs.SelectedIndex;
            var bounds = e.Bounds;
            using (var background = new SolidBrush(selected ? Paper : Header))
                e.Graphics.FillRectangle(background, bounds);
            using (var border = new SolidBrush(selected ? Accent : Rule))
                e.Graphics.FillRectangle(border, bounds.Left, bounds.Bottom - (selected ? 2 : 1), bounds.Width, selected ? 2 : 1);
            TextRenderer.DrawText(e.Graphics, tabs.TabPages[e.Index].Text, tabs.Font,
                Rectangle.Inflate(bounds, -6, 0), selected ? Ink : Muted,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
            if ((e.State & DrawItemState.Focus) != 0)
                ControlPaint.DrawFocusRectangle(e.Graphics, Rectangle.Inflate(bounds, -3, -3));
        }

        private sealed class WarmStripRenderer : ToolStripProfessionalRenderer
        {
            internal WarmStripRenderer() : base(new WarmStripColors()) { RoundedEdges = false; }
        }

        private sealed class WarmStripColors : ProfessionalColorTable
        {
            public override Color ToolStripGradientBegin { get { return Paper; } }
            public override Color ToolStripGradientMiddle { get { return Paper; } }
            public override Color ToolStripGradientEnd { get { return Paper; } }
            public override Color ToolStripBorder { get { return Rule; } }
            public override Color ToolStripDropDownBackground { get { return Paper; } }
            public override Color ImageMarginGradientBegin { get { return Header; } }
            public override Color ImageMarginGradientMiddle { get { return Header; } }
            public override Color ImageMarginGradientEnd { get { return Header; } }
            public override Color MenuItemSelected { get { return AccentTint; } }
            public override Color MenuItemBorder { get { return Rule; } }
            public override Color ButtonSelectedGradientBegin { get { return AccentTint; } }
            public override Color ButtonSelectedGradientMiddle { get { return AccentTint; } }
            public override Color ButtonSelectedGradientEnd { get { return AccentTint; } }
            public override Color ButtonSelectedBorder { get { return Rule; } }
        }
    }
}
