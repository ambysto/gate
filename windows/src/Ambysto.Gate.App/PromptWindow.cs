using System;
using System.Runtime.InteropServices;
using Ambysto.Gate.Core.Filter;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Prompt;
using Ambysto.Gate.Core.Rules;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.Graphics;
using Windows.System;
using WinRT.Interop;

namespace Ambysto.Gate.App;

/// <summary>
/// SPEC §6: Non-activating topmost connection prompt window.
/// Never steals keyboard focus on appearance; A = Allow and B = Block work only after pointer click or Ctrl+Alt+G.
/// </summary>
internal sealed class PromptWindow : Window
{
    private const int SwShowNoActivate = 4;
    private const uint SwpNoActivate = 0x0010;
    private const uint SwpNoMove = 0x0002;
    private const uint SwpNoSize = 0x0001;
    private const uint SwpShowWindow = 0x0040;
    private static readonly nint HwndTopMost = -1;

    private readonly GateRuntime _runtime;
    private readonly TextBlock _waitingCounterText;
    private readonly TextBlock _headlineText;
    private readonly TextBlock _endpointMetaText;
    private readonly TextBlock _signingBadgeText;
    private readonly TextBlock _parentChainText;
    private readonly TextBlock _lastHourText;
    private readonly TextBlock _countdownText;
    private readonly TextBlock _anotherCopyText;
    private readonly Expander _optionsExpander;
    private readonly RadioButton _destAnyRadio;
    private readonly RadioButton _destOnlyThisRadio;
    private readonly CheckBox _includeChildrenCheck;
    private readonly ComboBox _durationCombo;
    private readonly TextBlock _validationErrorText;
    private readonly TextBlock _focusHintText;

    private ProgramIdentity? _currentProgram;
    private PromptChoices? _choices;

    public PromptWindow(GateRuntime runtime)
    {
        _runtime = runtime ?? throw new ArgumentNullException(nameof(runtime));
        Title = "Ambysto Gate — Connection Prompt";

        var root = new Border
        {
            Background = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 19, 17, 28)),
            BorderBrush = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 107, 92, 232)),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(18),
        };

        root.PointerPressed += (_, _) =>
        {
            _runtime.Controller.Prompts.Focus.FocusByPointerClick();
            UpdateFocusHint();
        };
        root.KeyDown += OnRootKeyDown;

        var stack = new StackPanel { Spacing = 8 };

        _waitingCounterText = new TextBlock
        {
            FontSize = 12,
            Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 196, 181, 253)),
        };
        stack.Children.Add(_waitingCounterText);

        _headlineText = new TextBlock
        {
            FontSize = 16,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
            TextWrapping = TextWrapping.Wrap,
            Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 245, 243, 255)),
        };
        stack.Children.Add(_headlineText);

        _endpointMetaText = new TextBlock
        {
            FontSize = 13,
            Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 165, 161, 184)),
        };
        stack.Children.Add(_endpointMetaText);

        _signingBadgeText = new TextBlock
        {
            FontSize = 12,
            Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 237, 112, 143)),
        };
        stack.Children.Add(_signingBadgeText);

        _parentChainText = new TextBlock
        {
            FontSize = 12,
            TextWrapping = TextWrapping.Wrap,
            Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 165, 161, 184)),
        };
        stack.Children.Add(_parentChainText);

        _lastHourText = new TextBlock
        {
            FontSize = 12,
            Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 165, 161, 184)),
        };
        stack.Children.Add(_lastHourText);

        _anotherCopyText = new TextBlock
        {
            FontSize = 12,
            Visibility = Visibility.Collapsed,
            Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 237, 112, 143)),
        };
        stack.Children.Add(_anotherCopyText);

        _countdownText = new TextBlock
        {
            FontSize = 12,
            Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 196, 181, 253)),
        };
        stack.Children.Add(_countdownText);

        var optionsPanel = new StackPanel { Spacing = 6 };
        _destAnyRadio = new RadioButton { Content = "Any destination", IsChecked = true, GroupName = "PromptDest" };
        _destOnlyThisRadio = new RadioButton { Content = "Only this destination and port", GroupName = "PromptDest" };
        _includeChildrenCheck = new CheckBox { Content = "Include child processes" };

        _durationCombo = new ComboBox { Width = 240, SelectedIndex = 2 };
        _durationCombo.Items.Add("This connection only");
        _durationCombo.Items.Add("Until this app quits");
        _durationCombo.Items.Add("Always");
        _durationCombo.Items.Add("Until a chosen time (Pro)");
        _durationCombo.SelectionChanged += OnDurationSelectionChanged;

        optionsPanel.Children.Add(_destAnyRadio);
        optionsPanel.Children.Add(_destOnlyThisRadio);
        optionsPanel.Children.Add(_includeChildrenCheck);
        optionsPanel.Children.Add(_durationCombo);

        _optionsExpander = new Expander
        {
            Header = "Rule options",
            IsExpanded = false,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            Content = optionsPanel,
        };
        stack.Children.Add(_optionsExpander);

        _validationErrorText = new TextBlock
        {
            FontSize = 12,
            Visibility = Visibility.Collapsed,
            Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 237, 112, 143)),
        };
        stack.Children.Add(_validationErrorText);

        var buttonRow = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 12,
            Margin = new Thickness(0, 6, 0, 0),
        };

        var allowButton = new Button
        {
            Content = "Allow (A)",
            Width = 140,
        };
        allowButton.Click += (_, _) => SubmitAnswer(RuleAction.Allow);

        var blockButton = new Button
        {
            Content = "Block (B)",
            Width = 140,
        };
        blockButton.Click += (_, _) => SubmitAnswer(RuleAction.Block);

        buttonRow.Children.Add(allowButton);
        buttonRow.Children.Add(blockButton);
        stack.Children.Add(buttonRow);

        _focusHintText = new TextBlock
        {
            FontSize = 11,
            Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 130, 126, 148)),
        };
        stack.Children.Add(_focusHintText);

        root.Child = stack;
        Content = root;

        ConfigureAppWindow();
        UpdateFocusHint();
    }

    public void ShowNonActivating()
    {
        nint hwnd = WindowNative.GetWindowHandle(this);
        if (hwnd != 0)
        {
            _ = ShowWindow(hwnd, SwShowNoActivate);
            _ = SetWindowPos(hwnd, HwndTopMost, 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpNoActivate | SwpShowWindow);
        }

        _runtime.Controller.Prompts.Focus.OnPromptShownNonActivating();
        UpdateFocusHint();
    }

    public void ActivateByUserFocus()
    {
        Activate();
        UpdateFocusHint();
    }

    public void BindSnapshot(PromptViewSnapshot snapshot, int totalWaitingApps, DateTimeOffset nowUtc)
    {
        bool changedProgram = _currentProgram != snapshot.Program;
        _currentProgram = snapshot.Program;

        ProcessSnapshot proc = snapshot.LeadConnection.OwningService ?? snapshot.LeadConnection.Process;
        if (changedProgram || _choices is null)
        {
            _choices = new PromptChoices(_runtime.Controller.Engine, proc, nowUtc);
            _destAnyRadio.IsChecked = _choices.SelectedDestination == PromptDestinationChoice.AnyDestination;
            _destOnlyThisRadio.IsChecked = _choices.SelectedDestination == PromptDestinationChoice.OnlyThisDestinationAndPort;
            _includeChildrenCheck.IsChecked = _choices.IncludeChildProcesses;
            _durationCombo.SelectedIndex = _choices.SelectedDuration switch
            {
                PromptDurationChoice.ThisConnectionOnly => 0,
                PromptDurationChoice.UntilThisAppQuits => 1,
                PromptDurationChoice.Always => 2,
                PromptDurationChoice.UntilChosenTime => 3,
                _ => 2,
            };
        }

        bool isSigInactive = _runtime.Controller.Store.Programs.IsSignatureInactive(snapshot.Program);
        FormattedPromptModel formatted = PromptPresenter.Format(
            snapshot,
            totalWaitingApps,
            _runtime.Controller.Engine.DisplayCache,
            _runtime.Controller.Engine.ReverseResolver,
            isSigInactive,
            nowUtc);

        _waitingCounterText.Text = totalWaitingApps == 1 ? "1 app waiting" : $"{totalWaitingApps} apps waiting";
        _headlineText.Text = formatted.HeadlineText;
        _endpointMetaText.Text = $"Port {formatted.Port} · {formatted.Protocol.ToString().ToUpperInvariant()}" +
                                 (formatted.AdditionalDestinationsText is { } extra ? $" · {extra}" : string.Empty);
        _signingBadgeText.Text = $"Signature: {formatted.SigningBadge}";
        _parentChainText.Text = formatted.DisplayedParentChain.Count > 0
            ? "Started by: " + string.Join(" → ", System.Linq.Enumerable.Select(formatted.DisplayedParentChain, a => a.Name))
            : $"Path: {formatted.ExpandedPath}";
        _lastHourText.Text = $"{formatted.LastHourConnectionsText} · {formatted.LastHourDataUsedText}";
        _countdownText.Text = formatted.TimeoutOutcomeText;

        if (!string.IsNullOrWhiteSpace(formatted.AnotherCopyNotice))
        {
            _anotherCopyText.Text = formatted.AnotherCopyNotice;
            _anotherCopyText.Visibility = Visibility.Visible;
        }
        else
        {
            _anotherCopyText.Visibility = Visibility.Collapsed;
        }

        UpdateFocusHint();
    }

    private void OnDurationSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_choices is null)
        {
            return;
        }

        PromptDurationChoice selected = _durationCombo.SelectedIndex switch
        {
            0 => PromptDurationChoice.ThisConnectionOnly,
            1 => PromptDurationChoice.UntilThisAppQuits,
            2 => PromptDurationChoice.Always,
            3 => PromptDurationChoice.UntilChosenTime,
            _ => PromptDurationChoice.Always,
        };

        _choices.TrySelectDuration(selected);
        _destAnyRadio.IsEnabled = _choices.IsDestinationOptionEnabled;
        _destOnlyThisRadio.IsEnabled = _choices.IsDestinationOptionEnabled;
        _includeChildrenCheck.IsEnabled = _choices.IsIncludeChildrenEnabled;
    }

    private void OnRootKeyDown(object sender, KeyRoutedEventArgs e)
    {
        PromptKeyInput key = e.Key switch
        {
            VirtualKey.A => PromptKeyInput.KeyA,
            VirtualKey.B => PromptKeyInput.KeyB,
            VirtualKey.Enter => PromptKeyInput.Enter,
            VirtualKey.Escape => PromptKeyInput.Escape,
            _ => PromptKeyInput.Other,
        };

        if (_runtime.Controller.Prompts.Focus.TryHandleKey(key, out RuleAction? action) && action.HasValue)
        {
            e.Handled = true;
            SubmitAnswer(action.Value);
        }
    }

    private void SubmitAnswer(RuleAction action)
    {
        if (_currentProgram is null || _choices is null)
        {
            return;
        }

        _choices.SelectedDestination = _destOnlyThisRadio.IsChecked == true
            ? PromptDestinationChoice.OnlyThisDestinationAndPort
            : PromptDestinationChoice.AnyDestination;
        _choices.IncludeChildProcesses = _includeChildrenCheck.IsChecked == true;

        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        if (!_choices.ValidateAndBuildAnswer(action, nowUtc, out PromptAnswer? answer) || answer is null)
        {
            _validationErrorText.Text = _choices.InlineValidationError ?? "Invalid prompt options.";
            _validationErrorText.Visibility = Visibility.Visible;
            return;
        }

        _validationErrorText.Visibility = Visibility.Collapsed;
        _runtime.Controller.Service.AnswerPrompt(_currentProgram, answer, nowUtc);
        _runtime.RefreshUiState(nowUtc);
    }

    private void UpdateFocusHint()
    {
        _focusHintText.Text = _runtime.Controller.Prompts.Focus.IsFocusedByUser
            ? "Keyboard active: press A to Allow, B to Block (Enter and Esc do nothing)."
            : "Click prompt or press Ctrl+Alt+G to enable A / B keyboard shortcuts.";
    }

    private void ConfigureAppWindow()
    {
        try
        {
            AppWindow appWin = AppWindow;
            appWin.Resize(new SizeInt32(460, 420));
            if (appWin.Presenter is OverlappedPresenter presenter)
            {
                presenter.IsAlwaysOnTop = true;
                presenter.IsMaximizable = false;
                presenter.IsMinimizable = false;
            }
        }
        catch
        {
        }
    }

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ShowWindow(nint hWnd, int nCmdShow);

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetWindowPos(
        nint hWnd,
        nint hWndInsertAfter,
        int x,
        int y,
        int cx,
        int cy,
        uint uFlags);
}
