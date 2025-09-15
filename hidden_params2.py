# -*- coding: utf-8 -*-
from burp import IBurpExtender, IContextMenuFactory, ITab
from javax.swing import JPanel, JScrollPane, JTextArea, JMenuItem
from java.awt import BorderLayout
from java.util import ArrayList
import re

class BurpExtender(IBurpExtender, IContextMenuFactory, ITab):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("Hidden Parameter Finder")

        # Create UI components
        self._panel = JPanel(BorderLayout())
        self._outputArea = JTextArea()
        self._outputArea.setEditable(False)
        scrollPane = JScrollPane(self._outputArea)

        self._panel.add(scrollPane, BorderLayout.CENTER)

        # Register context menu
        callbacks.registerContextMenuFactory(self)

        # Register tab
        callbacks.addSuiteTab(self)

        print("Hidden Parameter Finder extension loaded successfully!")

    def createMenuItems(self, contextMenuInvocation):
        menuItems = ArrayList()

        if contextMenuInvocation.getInvocationContext() == contextMenuInvocation.CONTEXT_PROXY_HISTORY:
            menuItem = JMenuItem("Find Hidden Parameters", actionPerformed=lambda x: self.findHiddenParameters(contextMenuInvocation))
            menuItems.add(menuItem)

        return menuItems

    def findHiddenParameters(self, contextMenuInvocation):
        # Clear previous results
        self._outputArea.setText("")

        # Get selected messages
        messages = contextMenuInvocation.getSelectedMessages()

        if not messages:
            self._outputArea.setText("No messages selected!")
            return

        hidden_params = set()
        total_requests = len(messages)

        for message in messages:
            # Get response bytes
            responseBytes = message.getResponse()

            if responseBytes is None:
                continue

            # Convert response to string for parsing
            responseInfo = self._helpers.analyzeResponse(responseBytes)
            headers = responseInfo.getHeaders()
            bodyOffset = responseInfo.getBodyOffset()
            body = self._helpers.bytesToString(responseBytes[bodyOffset:])

            # Look for hidden parameters in the response body only
            self._findParamsInText(body, hidden_params)

        # Display results
        output = "Hidden Parameter Analysis Results:\n"
        output += "=" * 50 + "\n"
        output += "Total responses analyzed: {}\n".format(total_requests)
        output += "Unique hidden parameters found: {}\n".format(len(hidden_params))
        output += "=" * 50 + "\n\n"

        if hidden_params:
            output += "Hidden Parameters Found:\n"
            output += "-" * 30 + "\n"
            for param in sorted(hidden_params):
                output += "{}\n".format(param)
        else:
            output += "No hidden parameters found in the selected responses.\n"

        self._outputArea.setText(output)
        print(output)

    def _findParamsInText(self, text, param_set):
        # Regex pattern to find hidden input fields and their values
        patterns = [
            # Hidden input fields with name and value
            r'<input[^>]*type=["\']hidden["\'][^>]*name=["\']([^"\']+)["\'][^>]*value=["\']([^"\']*)["\']',
            r'<input[^>]*type=["\']hidden["\'][^>]*value=["\']([^"\']*)["\'][^>]*name=["\']([^"\']+)["\']',
            r'name=["\']([^"\']+)["\'][^>]*value=["\']([^"\']*)["\'][^>]*type=["\']hidden["\']',
            r'value=["\']([^"\']*)["\'][^>]*name=["\']([^"\']+)["\'][^>]*type=["\']hidden["\']',

            # Just hidden input field names (fallback)
            r'<input[^>]*type=["\']hidden["\'][^>]*name=["\']([^"\']+)["\']',
            r'name=["\']([^"\']+)["\'][^>]*type=["\']hidden["\']'
        ]

        for pattern in patterns:
            matches = re.findall(pattern, text, re.IGNORECASE)
            for match in matches:
                if isinstance(match, tuple):
                    # If we found both name and value
                    if len(match) == 2:
                        param_name = match[0] if 'name' in pattern else match[1]
                        param_value = match[1] if 'name' in pattern else match[0]
                        param_set.add("{} = {}".format(param_name, param_value))
                    elif len(match) == 1:
                        param_set.add(match[0])
                else:
                    param_set.add(match)

    # ITab implementation
    def getTabCaption(self):
        return "Hidden Params"

    def getUiComponent(self):
        return self._panel
