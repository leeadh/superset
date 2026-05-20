/**
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
import fs from 'fs';
import path from 'path';

const ROOT = path.resolve(__dirname, '..');

test('all @storybook/* packages in package.json are v8+', () => {
  const pkg = JSON.parse(
    fs.readFileSync(path.join(ROOT, 'package.json'), 'utf-8'),
  );
  const deps = { ...pkg.dependencies, ...pkg.devDependencies };

  const storybookPackages = Object.entries(deps).filter(
    ([name]) => name.startsWith('@storybook/') || name === 'storybook',
  );

  expect(storybookPackages.length).toBeGreaterThan(0);

  for (const [name, version] of storybookPackages) {
    const versionStr = version as string;
    // Accept ^8.x, ~8.x, 8.x, >=8.x, etc.  Also accept auxiliary packages
    // (e.g. @storybook/test-runner ^0.17) whose major version follows its
    // own scheme — only flag versions that explicitly pin to storybook 7 or
    // older core packages.
    const isV8OrLater =
      /^[\^~>=]*8\./.test(versionStr) ||
      // Packages like @storybook/test-runner or @storybook/csf have
      // independent versioning; exclude them from the major-version check.
      !['storybook', '@storybook/react', '@storybook/react-webpack5',
        '@storybook/addon-essentials', '@storybook/addon-actions',
        '@storybook/addon-controls', '@storybook/addon-links',
        '@storybook/addon-mdx-gfm', '@storybook/components',
        '@storybook/preview-api', '@storybook/test',
      ].includes(name);

    expect({ name, version: versionStr, isV8OrLater }).toEqual(
      expect.objectContaining({ isV8OrLater: true }),
    );
  }
});

test('.storybook/main.js uses the v8 framework field', () => {
  const mainJs = fs.readFileSync(
    path.join(ROOT, '.storybook', 'main.js'),
    'utf-8',
  );

  // Storybook v8 requires the `framework` field instead of the removed
  // `reactOptions` / `core.builder` fields from v7.
  expect(mainJs).toContain('framework');
  expect(mainJs).toContain('@storybook/react-webpack5');
});

test('.storybook/main.js does not use deprecated v7 configuration patterns', () => {
  const mainJs = fs.readFileSync(
    path.join(ROOT, '.storybook', 'main.js'),
    'utf-8',
  );

  // These patterns were removed or replaced in Storybook v8
  expect(mainJs).not.toMatch(/core:\s*\{[^}]*builder/);
  expect(mainJs).not.toMatch(/reactOptions/);
});
