import test from 'node:test';
import assert from 'node:assert/strict';
import {
  canonicalHost,
  defaultPath,
  domainMatch,
  isIpHost,
  isPublicSuffix,
  pathMatch,
  secureContextOf,
  siteOf,
} from '../src/match.mjs';

test('domain-match 的边界：后缀必须落在标签边界上', () => {
  assert.equal(domainMatch('www.example.com', 'example.com'), true);
  assert.equal(domainMatch('example.com', 'example.com'), true);
  assert.equal(domainMatch('a.b.example.com', 'b.example.com'), true);
  // 这一条写错就等于把 .example.com 的 cookie 发给 notexample.com
  assert.equal(domainMatch('notexample.com', 'example.com'), false);
  assert.equal(domainMatch('example.com.evil.net', 'example.com'), false);
});

test('domain-match 不接受 IP 主机', () => {
  assert.equal(domainMatch('127.0.0.1', '0.0.1'), false);
  assert.equal(domainMatch('127.0.0.1', '127.0.0.1'), true);
  assert.equal(domainMatch('[::1]', '::1'), true);
  assert.equal(isIpHost('127.0.0.1'), true);
  assert.equal(isIpHost('::1'), true);
  assert.equal(isIpHost('example.com'), false);
});

test('domain-match 大小写与前导点', () => {
  assert.equal(domainMatch('APP.Example.COM', '.example.com'), true);
  assert.equal(domainMatch('app.example.com.', 'example.com'), true);
});

test('path-match：/foo 不匹配 /foobar', () => {
  assert.equal(pathMatch('/foo/bar', '/foo'), true);
  assert.equal(pathMatch('/foo', '/foo'), true);
  assert.equal(pathMatch('/foo/', '/foo'), true);
  assert.equal(pathMatch('/foobar', '/foo'), false);
  // 反过来：cookie 在 /foo/，请求正好是 /foo，不算匹配
  assert.equal(pathMatch('/foo', '/foo/'), false);
  assert.equal(pathMatch('/foo/bar', '/foo/'), true);
});

test('path-match：根路径匹配一切', () => {
  assert.equal(pathMatch('/', '/'), true);
  assert.equal(pathMatch('/anything/deep', '/'), true);
});

test('default-path 按最后一个斜杠截断', () => {
  assert.equal(defaultPath('/a/b/c'), '/a/b');
  assert.equal(defaultPath('/a'), '/');
  assert.equal(defaultPath('/'), '/');
  assert.equal(defaultPath(''), '/');
  assert.equal(defaultPath('relative'), '/');
  assert.equal(defaultPath('/a/'), '/a');
});

test('公共后缀表：只认表内的，未命中一律不报', () => {
  assert.equal(isPublicSuffix('com'), true);
  assert.equal(isPublicSuffix('co.uk'), true);
  assert.equal(isPublicSuffix('github.io'), true);
  assert.equal(isPublicSuffix('example.com'), false);
  // 故意不在表里 —— 宁可漏报，也不要把公司内网域名误判成公共后缀
  assert.equal(isPublicSuffix('internal.corp'), false);
});

test('siteOf 用公共后缀表切可注册域', () => {
  assert.equal(siteOf('app.example.com'), 'example.com');
  assert.equal(siteOf('a.b.example.co.uk'), 'example.co.uk');
  assert.equal(siteOf('example.com'), 'example.com');
  assert.equal(siteOf('localhost'), 'localhost');
  assert.equal(siteOf('127.0.0.1'), '127.0.0.1');
});

test('安全上下文：https 与 localhost 都算', () => {
  assert.equal(secureContextOf(new URL('https://x.test/')), true);
  assert.equal(secureContextOf(new URL('http://x.test/')), false);
  assert.equal(secureContextOf(new URL('http://localhost:3000/')), true);
  assert.equal(secureContextOf(new URL('http://127.0.0.1/')), true);
});

test('canonicalHost 去方括号与尾点', () => {
  assert.equal(canonicalHost('[::1]'), '::1');
  assert.equal(canonicalHost('Example.COM.'), 'example.com');
});
