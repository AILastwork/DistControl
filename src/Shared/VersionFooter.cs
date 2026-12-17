using System.Diagnostics;
using System.Collections.Generic;
using System.Drawing;
using System.Reflection;
using System.Windows.Forms;

namespace DistControl
{
    internal static class VersionFooter
    {
        internal static string Text
        {
            get { return "Версия " + FileVersionInfo.GetVersionInfo(Assembly.GetExecutingAssembly().Location).FileVersion; }
        }

        internal static void AddTo(Form form)
        {
            if (form.Controls.ContainsKey("programVersion")) return;
            // Add a separate bottom row without covering the existing fields.
            int originalHeight = form.ClientSize.Height;
            Dictionary<Control, Rectangle> bounds = new Dictionary<Control, Rectangle>();
            foreach (Control control in form.Controls) bounds.Add(control, control.Bounds);
            form.ClientSize = new Size(form.ClientSize.Width, originalHeight + 24);
            foreach (KeyValuePair<Control, Rectangle> item in bounds) item.Key.Bounds = item.Value;
            form.Controls.Add(new Label
            {
                Name = "programVersion",
                Text = Text,
                AutoSize = false,
                TextAlign = ContentAlignment.MiddleRight,
                ForeColor = SystemColors.GrayText,
                Left = 12,
                Top = originalHeight,
                Width = form.ClientSize.Width - 24,
                Height = 22,
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right
            });
        }

        internal static void ShowMessage(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            using (Form form = new Form())
            {
                form.Text = caption;
                form.ClientSize = new Size(620, 270);
                form.StartPosition = FormStartPosition.CenterScreen;
                form.MinimizeBox = false;
                form.MaximizeBox = false;
                form.FormBorderStyle = FormBorderStyle.FixedDialog;
                form.Icon = icon == MessageBoxIcon.Error ? SystemIcons.Error : SystemIcons.Information;
                form.Controls.Add(new TextBox
                {
                    Text = text, ReadOnly = true, Multiline = true, ScrollBars = ScrollBars.Vertical,
                    BorderStyle = BorderStyle.None, BackColor = SystemColors.Control,
                    Left = 18, Top = 18, Width = 584, Height = 192
                });
                Button close = new Button { Text = "OK", DialogResult = DialogResult.OK,
                    Left = 502, Top = 226, Width = 100, Height = 30 };
                form.Controls.Add(close);
                form.AcceptButton = close;
                form.CancelButton = close;
                AddTo(form);
                form.ShowDialog();
            }
        }
    }
}
