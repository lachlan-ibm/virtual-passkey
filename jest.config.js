module.exports = {
  testEnvironment: 'node',
  roots: ['<rootDir>/tests'],
  testMatch: ['**/*.test.ts'],
  transform: {
    '^.+\\.[tj]s$': ['ts-jest', { tsconfig: { module: 'commonjs', target: 'ES2020', allowJs: true, esModuleInterop: true, strict: true, skipLibCheck: true, isolatedModules: true } }]
  },
  transformIgnorePatterns: ['/node_modules/(?!@noble/)']
};
