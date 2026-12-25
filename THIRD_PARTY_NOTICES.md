# Third-party notices

The MIT License in `LICENSE` covers the code written for this plugin. It does not cover the following material.

## TeamSpeak 3 client plugin SDK

`include/` and `src/plugin.h` are unmodified files from the [TeamSpeak 3 client plugin SDK](https://github.com/teamspeak/ts3client-pluginsdk), Copyright (c) TeamSpeak Systems GmbH, all rights reserved. `src/plugin.c` started from the SDK's demo plugin and still contains parts of it.

## Qt

The plugin uses [Qt](https://www.qt.io/) 5.15.2, Copyright (c) The Qt Company Ltd. and other contributors, under the [GNU LGPL version 3](https://www.gnu.org/licenses/lgpl-3.0.html). It links dynamically to the Qt libraries that come with the TeamSpeak client. No Qt libraries are included in this repository or in the plugin package.
