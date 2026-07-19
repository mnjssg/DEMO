# Spring Security 6 从零到认证：一个教学 Demo 的完整学习笔记

> 从一个手写的 Session 认证系统，到完全使用 Spring Security 6 重构，本文记录了整个学习路径中每一个"为什么"。

---

## 目录

1. [前置知识：Maven 和 Spring 分别是什么](#1-前置知识maven-和-spring-分别是什么)
2. [项目结构：src、target、pom.xml 各司其职](#2-项目结构srctargetpomxml-各司其职)
3. [启动一个请求：13 个 Filter 排成的安检通道](#3-启动一个请求13-个-filter-排成的安检通道)
4. [未登录访问：从拦截到重定向的完整链路](#4-未登录访问从拦截到重定向的完整链路)
5. [用户登录：认证流程的 9 个步骤逐帧拆解](#5-用户登录认证流程的-9-个步骤逐帧拆解)
   - [5.5 一图胜千言：完整请求处理流程全景图](#55-一图胜千言spring-security-完整请求处理流程全景图)
6. [登录之后：SecurityContext 是如何"记住你"的](#6-登录之后securitycontext-是如何记住你的)
7. [权限控制：角色、授权与 403 页面](#7-权限控制角色授权与-403-页面)
8. [退出登录：清理工作的三件事](#8-退出登录清理工作的三件事)
9. [CSRF 防护：Token、SameSite 和 Cookie 安全](#9-csrf-防护tokensamesite-和-cookie-安全)
10. [与手写 Session 版的完整对照](#10-与手写-session-版的完整对照)
11. [安全加固：这个项目还有哪些漏洞](#11-安全加固这个项目还有哪些漏洞)
12. [九个核心问题速查](#12-九个核心问题速查)
13. [深度问答：学习过程中的关键疑问](#13-深度问答学习过程中的关键疑问)
    - [13.1 既然两边逻辑一样，为什么选 Spring Security？](#131-既然两边逻辑一样为什么选-spring-security原版代码量更少啊)
    - [13.2 认证通过后清除密码——Session 泄露怎么办？](#132-认证通过后立刻清除密码session-泄露怎么办)
    - [13.3 普通开发者能拿到密码吗？](#133-普通开发者能拿到密码吗)
    - [13.4 CustomUserDetailsService 是类还是函数？](#134-customuserdetailsservice-和-bcryptpasswordencoder-是类还是函数)
    - [13.5 SecurityConfig 里代码逻辑在哪里？](#135-securityconfig-里全是注释代码逻辑在哪里)
    - [13.6 每个请求都要经过全部 13 个 Filter 吗？](#136-每个请求都要经过全部-13-个-filter-吗)
    - [13.7 SecurityContext 为什么放 ThreadLocal？](#137-securitycontext-为什么要放到-threadlocal-里)
    - [13.8 请求体是什么？请求头和请求体怎么分？](#138-请求体是什么请求头和请求体是怎么分的)
    - [13.9 开了 Cookie 安全属性能完全防 CSRF 吗？](#139-开了-httponly-secure-samesitelax就能完全防-csrf-吗)
    - [13.10 内存泄漏的后果只有数据泄露吗？](#1310-内存泄漏的后果只有数据泄露吗)
    - [13.11 @Configuration/@EnableWebSecurity/@Bean 的作用？](#1311-configurationenablewebsecuritybean-各起到什么作用)
    - [13.12 Controller 和 Filter 是什么关系？](#1312-controller-和-filter-是什么关系)
    - [13.13 SPRING_SECURITY_CONTEXT 被知道能利用吗？](#1313-spring_security_context-这个默认-key-被攻击者知道了能利用吗)
    - [13.14 ThreadLocal 只活在 Tomcat 里吗？](#1314-threadlocal-只活在-tomcat-里吗它的生命周期是什么)
14. [学习路线总结](#-学习路线总结)

---

## 1. 前置知识：Maven 和 Spring 分别是什么

**它们不是一个层面的东西。**

```
Maven  = 管项目（你的项目怎么构建、怎么打包、依赖从哪里下载）
Spring = 写功能（你的业务逻辑怎么实现、HTTP 请求怎么处理）

类比：
  Maven  = 建筑工地的项目部（管材料采购、施工流程）
  Spring = 预制件供应商（提供现成的门窗、墙体、楼梯）
  你的代码 = 设计师图纸（决定房子长什么样）
```

### Maven — 项目的"管家"

`pom.xml` 就是 Maven 的说明书，告诉它三件事：

```xml
<!-- ① 我是谁 -->
<groupId>com.demo</groupId>
<artifactId>authentication-spring-security</artifactId>
<version>1.0.0</version>

<!-- ② 我需要哪些库 -->
<dependencies>
    <dependency>spring-boot-starter-web</dependency>        <!-- 处理 HTTP 请求 -->
    <dependency>spring-boot-starter-security</dependency>   <!-- 安全框架 ⭐ -->
    <dependency>spring-boot-starter-data-jpa</dependency>   <!-- 数据库操作 -->
    <dependency>spring-boot-starter-thymeleaf</dependency>   <!-- HTML 模板 -->
    <dependency>h2</dependency>                              <!-- 内存数据库 -->
</dependencies>
```

一个命令 `mvn compile`，Maven 就自动下载这些 jar 包、编译 `.java` 文件、输出到 `target/` 目录。

### Spring — 帮你写功能的框架

你不用 Spring Security，就要自己写几千行的认证、授权、CSRF、Session 管理。用了 Spring Security，核心逻辑几行配置搞定，剩下的实现接口即可。

---

## 2. 项目结构：src、target、pom.xml 各司其职

```
Spring Security/
├── pom.xml                    ← Maven 的"说明书"（依赖清单 + 构建规则）
├── src/
│   ├── main/java/             ← 你写的 Java 源代码
│   │   └── com/demo/security/
│   │       ├── SecurityApplication.java       ← 启动类
│   │       ├── config/SecurityConfig.java     ← ⭐ 安全核心配置
│   │       ├── entity/User.java               ← 数据库表映射
│   │       ├── repository/UserRepository.java ← 数据库增删改查
│   │       ├── security/
│   │       │   ├── CustomUserDetails.java     ← UserDetails 接口实现
│   │       │   └── CustomUserDetailsService.java ← UserDetailsService 接口实现
│   │       ├── service/UserService.java       ← 业务逻辑（注册）
│   │       ├── controller/                    ← 页面跳转 + 数据展示
│   │       │   ├── AuthController.java
│   │       │   ├── HomeController.java
│   │       │   ├── UserController.java
│   │       │   └── AdminController.java
│   │       ├── constant/RoleConstants.java    ← 角色常量
│   │       └── initializer/DataInitializer.java ← 演示数据
│   ├── main/resources/
│   │   ├── application.properties             ← 所有配置
│   │   └── templates/                         ← Thymeleaf HTML 模板
│   │       ├── login.html
│   │       ├── register.html
│   │       ├── home.html
│   │       ├── user.html
│   │       ├── admin.html
│   │       └── access-denied.html
│   └── test/java/              ← 测试代码（不会打包进最终产品）
│       └── SecurityApplicationTests.java
└── target/                     ← Maven 自动生成（编译产物，不需要手动管理）
    ├── classes/                ← .java → .class 编译结果
    └── test-classes/           ← 测试代码编译结果
```

**关键理解**：`src/main/` 里的代码会打包进最终产品，`src/test/` 只用于构建时验证，不打包。`target/` 是 `mvn compile` 生成的，`mvn clean` 会删除它——所以永远不需要上传到 Git。

---

## 3. 启动一个请求：13 个 Filter 排成的安检通道

### 3.1 SecurityFilterChain 是什么？

**一个 HTTP 请求到达后，不是直接进入你的 Controller，而是先排队通过一串"安全安检关卡"。这串关卡就是 SecurityFilterChain。**

启动日志清晰印出了所有 13 个 Filter：

```
Will secure any request with [
  ① DisableEncodeUrlFilter
  ② WebAsyncManagerIntegrationFilter
  ③ SecurityContextHolderFilter          ← 从 Session 恢复用户信息
  ④ HeaderWriterFilter                   ← 安全响应头
  ⑤ CorsFilter                           ← 跨域控制
  ⑥ CsrfFilter                           ← 防跨站请求伪造
  ⑦ LogoutFilter                         ← 处理退出登录
  ⑧ UsernamePasswordAuthenticationFilter ← 处理登录表单
  ⑨ RequestCacheAwareFilter
  ⑩ SecurityContextHolderAwareRequestFilter
  ⑪ AnonymousAuthenticationFilter        ← 没登录的给"匿名"身份
  ⑫ ExceptionTranslationFilter           ← 异常→跳转登录页/403页
  ⑬ AuthorizationFilter                  ← 检查权限
]
```

### 3.2 每个请求都要经过全部 13 个吗？

**每个请求都经过这条链，但每个 Filter 内部有判断——不匹配就直接跳过。**

例如：

- `CsrfFilter`：只拦截 `POST/PUT/DELETE`，`GET` 请求直接跳过
- `UsernamePasswordAuthenticationFilter`：只拦截 `POST /login`，其他 URL 直接跳过
- `LogoutFilter`：只拦截 `/logout`，其他 URL 直接跳过

**谁来决定跳不跳过？** 你在 `SecurityConfig` 里的配置：

```java
http.authorizeHttpRequests(auth -> auth
    .requestMatchers("/login", "/register").permitAll()   // → AuthorizationFilter 跳过
    .requestMatchers("/admin/**").hasRole("ADMIN")         // → AuthorizationFilter 检查
);

http.formLogin(form -> form
    .loginProcessingUrl("/login")   // → UsernamePasswordAuthFilter 只拦截这里
);

http.logout(logout -> logout
    .logoutUrl("/logout")           // → LogoutFilter 只拦截这里
);
```

这些配置在 `http.build()` 时被"编译"进了对应的 Filter 对象里。

### 3.3 Filter 代码在哪里？

**全部在 jar 包里，不在你的项目里。** `spring-security-web-6.3.0.jar` 包含了所有 Filter 的实现代码。你的 `SecurityConfig` 只是在"配置"它们的行为，不是在"实现"它们。

> 类比：SecurityConfig = 点菜时的菜单勾选（☑ 宫保鸡丁、☑ 酸辣汤），真正炒菜的是厨房里的厨师（jar 包里的 Filter 代码）。你不需要进厨房。

---

## 4. 未登录访问：从拦截到重定向的完整链路

以用户直接访问 `GET /home` 为例：

```
① SecurityContextHolderFilter（③号）
   从 HttpSession 中取出 SecurityContext
   → 没登录 → SecurityContext 里是空的

② ~ ⑩ 各 Filter 跳过或做无关操作

⑪ AnonymousAuthenticationFilter
   发现 SecurityContextHolder 里还是空的
   → 塞一个匿名身份：
     new AnonymousAuthenticationToken("anonymousUser", "anonymousUser", "ROLE_ANONYMOUS")
   → 这样后续 Filter 知道"有个人，但没登录"

⑬ AuthorizationFilter
   检查 .anyRequest().authenticated()
   → 当前 Authentication 是匿名的 → isAuthenticated() = false
   → 抛出 AccessDeniedException！

⑫ ExceptionTranslationFilter（包裹在 AuthorizationFilter 外面）
   捕获 AccessDeniedException
   → 判断：Authentication 是匿名的 → 说明"没登录"（不是"权限不够"）
   → 调用 LoginUrlAuthenticationEntryPoint
   → response.sendRedirect("/login");
```

**关键区分**：`ExceptionTranslationFilter` 会根据异常类型区分处理：

| 状态 | 抛出异常 | 处理方式 |
|------|---------|---------|
| 没登录 | `AccessDeniedException` + 匿名 Authentication | 302 → `/login` |
| 权限不足 | `AccessDeniedException` + 已认证 Authentication | 403 → `/access-denied` |

这是 Spring Security 相比手写版的重要改进——手写版只能统一跳 `/login`，用户会困惑"我明明登录了为什么还要登录？"

---

## 5. 用户登录：认证流程的 9 个步骤逐帧拆解

### 5.1 GET 和 POST 在 HTTP 包里的区别

```
===== GET /login（显示登录页面）=====
GET /login HTTP/1.1
Host: localhost:8082
Cookie: JSESSIONID=83911F77...
                             ← 没有请求体（Body），参数在 URL 上


===== POST /login（提交登录表单）=====
POST /login HTTP/1.1
Host: localhost:8082
Cookie: JSESSIONID=83911F77...
Content-Type: application/x-www-form-urlencoded
Content-Length: 49
                             ← 空一行，分隔头部和 Body
username=demo&password=password123&_csrf=abc123
↑ 参数在请求体（Body）里，不在 URL 上
```

一个 HTTP 请求的结构就像一封信：**请求行**（方法+路径）是信封标题，**请求头**是信封上的标签，**空行**是分隔符，**请求体**是信纸里的内容。GET 没有 Body 是因为它只"去取东西"，不需要提交数据。

### 5.2 完整认证流程

```
步骤①：CsrfFilter（⑥号）
  提取 _csrf token → 和 Session 里存的比对 → 通过

步骤②：UsernamePasswordAuthenticationFilter（⑧号）
  只拦截 POST /login！
  从 request 提取 username 和 password
  构造 UsernamePasswordAuthenticationToken（isAuthenticated=false）

步骤③：AuthenticationManager.authenticate()
  "认证调度中心"——自己不做认证，交给 Provider

步骤④：DaoAuthenticationProvider.retrieveUser()
  → CustomUserDetailsService.loadUserByUsername("demo")
  → userRepository.findByUsername("demo")
  → new CustomUserDetails(user)  ← 把 User 实体包装成 Spring Security 认识的格式

步骤⑤：DaoAuthenticationProvider.additionalAuthenticationChecks()
  → passwordEncoder.matches("password123", "$2a$10$...")
  → ★ BCrypt.matches() 就是在这里被调用的！开发者不需要手写！

步骤⑥：DaoAuthenticationProvider.createSuccessAuthentication()
  → 创建新的 Token（isAuthenticated=true, credentials=null）
  → 密码从内存中清除，防止后续代码意外泄露

步骤⑦：SecurityContextHolder.setAuthentication(token)
  → 存入当前线程的 ThreadLocal

步骤⑧：SecurityContextHolderFilter（请求结束时）
  → 把 SecurityContext 持久化到 HttpSession
  → 清除 ThreadLocal（防止线程池复用时数据串扰）

步骤⑨：Tomcat 自动添加 Cookie
  → Set-Cookie: JSESSIONID=83911F77...; Path=/; HttpOnly
  → 302 重定向到 /home
```

### 5.3 Dao 是什么意思？

`DaoAuthenticationProvider` 中的 **DAO = Data Access Object（数据访问对象）**。它表示这个 Provider 是"从数据库查用户来做认证的"。与之对比：

- `LdapAuthenticationProvider` → 从 LDAP 目录服务认证
- `OAuth2LoginAuthenticationProvider` → 从 OAuth2 第三方登录认证

### 5.4 为什么认证后立刻清空密码？

不是怕"少一层鉴别"，而是避免密码在内存中意外泄露：

```java
// 认证前
UsernamePasswordAuthenticationToken("demo", "password123")
// 密码在内存里，整个请求链的任何代码都可能读到

// 认证后
UsernamePasswordAuthenticationToken(customUserDetails, null, [ROLE_ADMIN])
//                                                      ↑ 密码清空！
// 即使后面的代码打印了 getCredentials()，也只能拿到 null
```

### 5.5 一图胜千言：Spring Security 完整请求处理流程全景图

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         Spring Security 完整请求处理流程                      │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  浏览器                                 服务器                               │
│  ─────                                 ──────                               │
│                                                                             │
│  GET /home                                                                    │
│  ──────────→  SecurityContextHolderFilter: 从 Session 取出 SecurityContext    │
│                   ├→ 有认证? → 放行到 Controller                              │
│                   └→ 没认证? → AnonymousAuthenticationFilter 塞匿名身份       │
│                                                                             │
│              AuthorizationFilter: 检查 .authenticated()                       │
│                   └→ 匿名! → AccessDeniedException                           │
│                                                                             │
│              ExceptionTranslationFilter: 捕获异常                             │
│                   └→ 匿名=没登录 → 302 → /login ←──────────────── 浏览器收到   │
│                                                                             │
│  GET /login                                                                   │
│  ──────────→  permitAll() → AuthController.loginPage() → login.html          │
│                                                                             │
│  POST /login (username=demo&password=password123)                              │
│  ──────────→  CsrfFilter: 验证 _csrf token                                    │
│              UsernamePasswordAuthenticationFilter: 拦截!                      │
│                   └→ AuthenticationManager.authenticate()                     │
│                       └→ DaoAuthenticationProvider:                           │
│                           ① retrieveUser()                                    │
│                              └→ CustomUserDetailsService.loadUserByUsername() │
│                                 └→ userRepository.findByUsername("demo")      │
│                                 └→ new CustomUserDetails(user)                │
│                           ② additionalAuthenticationChecks()                  │
│                              └→ BCrypt.matches("password123", "$2a$10$...")   │
│                              └→ ✅ 匹配！                                     │
│                           ③ createSuccessAuthentication()                     │
│                              └→ 创建已认证的 Token (isAuthenticated=true)     │
│                   └→ SecurityContextHolder.setAuthentication(token)           │
│                   └→ 存 ThreadLocal                                          │
│                                                                             │
│              SecurityContextHolderFilter (请求结束):                           │
│                   └→ SecurityContext → session.setAttribute(...)              │
│                   └→ 清除 ThreadLocal                                        │
│                   └→ 302 /home + Set-Cookie: JSESSIONID=xxx ←── 浏览器收到    │
│                                                                             │
│  GET /home (带 Cookie: JSESSIONID=xxx)                                        │
│  ──────────→  SecurityContextHolderFilter: 从 Session 恢复 SecurityContext    │
│                   └→ SecurityContextHolder.setContext(...)                    │
│              AuthorizationFilter: 检查 .authenticated() → ✅ 通过!            │
│              HomeController.home(): 展示用户信息                                │
│                                                                             │
│  GET /admin (ROLE_USER 用户)                                                   │
│  ──────────→  AuthorizationFilter: 检查 .hasRole("ADMIN")                     │
│                   └→ 用户只有 [ROLE_USER]，没有 ROLE_ADMIN                    │
│                   └→ AccessDeniedException                                   │
│              ExceptionTranslationFilter:                                      │
│                   └→ 已认证但权限不够 → 403 → /access-denied ←── 浏览器收到    │
│                                                                             │
│  GET /logout                                                                  │
│  ──────────→  LogoutFilter:                                                   │
│                   └→ SecurityContextHolder.clearContext()                     │
│                   └→ session.invalidate()                                    │
│                   └→ Cookie 清除                                             │
│                   └→ 302 /login?logout ←── 浏览器收到                          │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

**这张图包含了五个完整场景，覆盖了本项目所有核心功能：**

| 场景 | 触发条件 | 核心 Filter | 结果 |
|------|---------|------------|------|
| 未登录访问 | `GET /home`（无 Cookie） | AuthorizationFilter → ExceptionTranslationFilter | 302 → `/login` |
| 显示登录页 | `GET /login` | permitAll() 放行 → AuthController | 200 → login.html |
| 提交登录 | `POST /login`（表单数据） | UsernamePasswordAuthFilter → DaoAuthenticationProvider → BCrypt.matches() | 302 → `/home` + `Set-Cookie: JSESSIONID` |
| 已登录访问 | `GET /home`（带 Cookie） | SecurityContextHolderFilter 恢复 → AuthorizationFilter 通过 | 200 → home.html |
| 权限不足 | `GET /admin`（ROLE_USER） | AuthorizationFilter 拒绝 → ExceptionTranslationFilter | 403 → `/access-denied` |
| 退出登录 | `GET /logout` | LogoutFilter 清理 | 302 → `/login?logout` |

> **阅读建议**：对照这张图，逐一在浏览器中实际触发每个场景，同时观察控制台的 DEBUG 日志。理论 + 可视化 + 动手实验 = 真正理解。

---

## 6. 登录之后：SecurityContext 是如何"记住你"的

### 6.1 双层存储机制

```
第1层：HttpSession（Tomcat 管理，跨请求持久化）
  Session ID: 83911F77...
  └─ "SPRING_SECURITY_CONTEXT" → SecurityContext 对象
       └─ Authentication
            ├─ principal: CustomUserDetails("demo", ROLE_ADMIN)
            ├─ credentials: null
            ├─ authorities: [ROLE_ADMIN]
            └─ authenticated: true

第2层：ThreadLocal（JDK 管理，同一个请求内共享）
  当前线程的"口袋"：
  └─ SecurityContext（同一个对象的引用）
```

**数据流向**：

```
请求开始：HttpSession ──读取──→ ThreadLocal  （让当前请求的代码都能快速拿到）
请求处理：Controller/Service 直接从 ThreadLocal 拿
请求结束：ThreadLocal ──写回──→ HttpSession  （持久化保存）
         ThreadLocal ──清除──→ （防止下一个请求拿到上一个用户的数据）
```

### 6.2 ThreadLocal 是什么？为什么不直接传参数？

`ThreadLocal` 是 JDK 自带的类，给每个线程一个私有的"口袋"。

**不用 ThreadLocal（Session 版）**——每个方法都要传用户参数：

```java
@GetMapping("/home")
public String home(HttpSession session) {
    UserSessionInfo user = (UserSessionInfo) session.getAttribute("SESSION_USER");
    userService.doSomething(user);  // ← 层层传参！
    return "home";
}
```

**用 ThreadLocal（Security 版）**——任何地方直接拿：

```java
@GetMapping("/home")
public String home() {
    Authentication auth = SecurityContextHolder.getContext().getAuthentication();
    userService.doSomething();  // ← Service 里面也能直接拿到！
    return "home";
}
```

### 6.3 为什么请求结束要清除 ThreadLocal？

Tomcat 用线程池复用线程。如果一个线程处理完请求后 `ThreadLocal` 没清，下一个请求被分配到同一个线程时，就会**读到上一个用户的 SecurityContext**——这就是数据串扰。

### 6.4 Session 是 Spring Security 创建的吗？

**不是。是 Tomcat 创建的。** 当代码第一次调用 `request.getSession()` 时，Tomcat 生成随机 Session ID、创建 HttpSession 对象、在响应中自动添加 `Set-Cookie: JSESSIONID=...`。Spring Security 只是"借用"了这个机制，把 `SecurityContext` 存在 Session 里。

### 6.5 Cookie 是什么时候返回的？

在 **第一次创建 Session 的 HTTP 响应** 中，由 Tomcat 自动添加。Spring Security 没有额外处理 Cookie——它复用了 Tomcat 的 Session 机制。

---

## 7. 权限控制：角色、授权与 403 页面

### 7.1 配置即声明

```java
http.authorizeHttpRequests(auth -> auth
    .requestMatchers("/admin/**").hasRole("ADMIN")
    // ↑ 声明：/admin 路径需要 ROLE_ADMIN 角色
    .requestMatchers("/user/**").hasAnyRole("USER", "ADMIN")
    // ↑ 声明：/user 路径需要 ROLE_USER 或 ROLE_ADMIN
    .anyRequest().authenticated()
    // ↑ 声明：其他所有路径都需要已登录
);
```

### 7.2 运行时检查

用户访问 `/admin` 时，`AuthorizationFilter` 执行：

```
① 从 SecurityContextHolder 取出 Authentication
② 获取 authorities：[ROLE_USER]
③ hasRole("ADMIN") → 查找 "ROLE_ADMIN"
④ 没找到 → 抛出 AccessDeniedException
⑤ ExceptionTranslationFilter 捕获
⑥ 判断：已认证但权限不够 → 302 → /access-denied
```

### 7.3 认证 ≠ 授权

```
认证（Authentication） = 验证你是谁
  → UsernamePasswordAuthenticationFilter 负责
  → 验证通过 → 给你"通行证"

授权（Authorization） = 检查你能干什么
  → AuthorizationFilter 负责
  → 看"通行证"上有没有对应的角色
```

### 7.4 三种获取当前用户的方式

```java
@GetMapping("/home")
public String home(
        Principal principal,           // 方式一：Java 标准，只有 getName()
        Authentication authentication   // 方式二：Spring Security，完整信息
) {
    principal.getName();                      // → "demo"
    authentication.getAuthorities();          // → [ROLE_ADMIN]
    authentication.isAuthenticated();         // → true

    // 方式三：任何地方都能调用（不需要方法参数！）
    SecurityContextHolder.getContext().getAuthentication();
}
```

`Principal` 本质上是 `Authentication.getPrincipal()` 的快捷方式。它是在 `DaoAuthenticationProvider.createSuccessAuthentication()` 中生成的——`CustomUserDetails` 对象被设为 `principal`。

---

## 8. 退出登录：清理工作的三件事

`LogoutFilter`（⑦号）拦截 `/logout`，自动执行三步清理：

```java
SecurityContextHolder.clearContext();   // ① 清 ThreadLocal
session.invalidate();                   // ② 销毁 HttpSession
cookie.setMaxAge(0);                    // ③ 清除 JSESSIONID Cookie
response.sendRedirect("/login?logout"); // ④ 重定向
```

你在 `SecurityConfig` 里只需一行配置：

```java
http.logout(logout -> logout
    .logoutUrl("/logout")
    .invalidateHttpSession(true)
    .deleteCookies("JSESSIONID")
);
```

---

## 9. CSRF 防护：Token、SameSite 和 Cookie 安全

### 9.1 CSRF 攻击原理

你登录了 `bank.com`（有 Cookie），又打开了 `hacker.com`。黑客的页面里藏着：

```html
<form action="http://bank.com/transfer" method="POST">
  <input name="to" value="hacker">
  <input name="amount" value="10000">
</form>
<script>document.forms[0].submit()</script>
```

浏览器自动把 `bank.com` 的 Cookie 附加上——银行以为是你本人的操作。

### 9.2 CsrfFilter 怎么防

每个表单嵌入一个随机 Token，提交时必须带上：

```html
<form th:action="@{/login}" method="post">
  <input type="hidden" th:name="${_csrf.parameterName}"
         th:value="${_csrf.token}"/>
  <!-- 渲染后：<input type="hidden" name="_csrf" value="随机Token12345"/> -->
</form>
```

黑客的网站拿不到这个 Token（浏览器同源策略限制），所以提交的请求会被拒绝。

### 9.3 Cookie 安全属性

```
JSESSIONID; HttpOnly; Secure; SameSite=Lax

HttpOnly    → 防 XSS 偷 Cookie（JS 读取不到）
Secure      → 防中间人截获（只在 HTTPS 连接中发送）
SameSite=Lax → 防跨站 POST 请求（从其他网站发起的 POST 不带 Cookie）
```

### 9.4 三层防线才能真正确保 CSRF 安全

```
SameSite=Lax  → 浏览器层面，防 90% 跨站攻击（老浏览器不支持）
CSRF Token    → 服务端层面，不依赖浏览器版本
消除 XSS 漏洞 → 应用层面，防内部突破

缺少任何一层 → 另两层的防护压力倍增
```

---

## 10. 与手写 Session 版的完整对照

| 步骤 | Spring Security 版 | 手写 Session 版 |
|------|-------------------|----------------|
| 请求入口 | `DelegatingFilterProxy` → `SecurityFilterChain`（13个Filter） | Tomcat → `DispatcherServlet` → `AuthenticationInterceptor`（1个拦截器） |
| 恢复安全上下文 | `SecurityContextHolderFilter` 从 Session 恢复 → ThreadLocal | `request.getSession(false)` → 手动取 attribute |
| CSRF 防护 | `CsrfFilter` 验证 `_csrf` token | ❌ 没有 |
| 登录认证 | `UsernamePasswordAuthenticationFilter`（8号Filter） | `AuthController.login()` 手动方法 |
| 加载用户 | `CustomUserDetailsService.loadUserByUsername()`（框架自动调用） | `userRepository.findByUsername()`（手写调用） |
| 密码验证 | `DaoAuthenticationProvider.additionalAuthenticationChecks()` 内部调用 `BCrypt.matches()` | `passwordEncoder.matches()`（手写调用） |
| 存储认证状态 | `SecurityContextHolder`（ThreadLocal） | `session.setAttribute("SESSION_USER", userInfo)` |
| Cookie 返回 | Tomcat 自动 `Set-Cookie: JSESSIONID` | 完全相同 |
| 授权检查 | `AuthorizationFilter` 检查 `hasRole()` | `AuthenticationInterceptor.preHandle()` 只检查是否登录 |
| 权限不足 | `ExceptionTranslationFilter` 区分 未登录→302 vs 权限不足→403 | ❌ 统一 302 到 /login |
| 退出登录 | `LogoutFilter` 清 Context + 销毁 Session + 清 Cookie | 手写 `session.invalidate()` |

**核心区别**：手写版代码量"看起来少"是因为它缺少了很多安全功能（CSRF、RBAC、403 区分等）。Spring Security 把工业级安全能力通过配置+接口实现的方式给你，你只需要实现 `UserDetailsService`，其余由框架自动编排。

---

## 11. 安全加固：这个项目还有哪些漏洞

| 漏洞 | 风险 | 原因 |
|------|------|------|
| H2 Console 暴露 | 🔴 高 | `spring.h2.console.enabled=true` 且 `/h2-console` 不在 Security 保护范围内 |
| Cookie 缺少 Secure/SameSite | 🟡 中 | 只配了 `HttpOnly`，缺了 `Secure` 和 `SameSite=Lax` |
| 无密码强度验证 | 🟡 中 | 可以用 `123456` 注册 |
| 登录无限流 | 🟡 中 | 登录接口没有失败次数限制，可暴力破解 |
| 注册接口泄露用户信息 | 🟡 中 | 返回"用户名已被使用"/"邮箱已被注册"可枚举用户 |
| 无 HTTPS | 🟡 中 | 密码和 Cookie 明文传输 |
| DEBUG 日志开启 | 🟢 低 | 生产环境应关闭 |

**已正确配置的**：BCrypt 密码哈希、CSRF Token、Session 固定攻击防护、HttpOnly Cookie、统一认证失败信息、角色权限控制、自定义 403 页面。

---

## 12. 九个核心问题速查

| 问题 | 答案 |
|------|------|
| 哪个 Filter 开始处理请求？ | `SecurityContextHolderFilter`（③号），从 Session 恢复 SecurityContext |
| `UsernamePasswordAuthenticationFilter` 何时执行？ | 只拦截 `POST /login`，其他 URL 直接跳过 |
| `AuthenticationManager` 做了什么？ | 认证调度中心——遍历 Provider，分发给能处理的去认证 |
| `AuthenticationProvider` 怎样验证密码？ | `retrieveUser()` 查用户 → `additionalAuthenticationChecks()` 验密码 |
| `BCrypt.matches()` 在哪里调用？ | `DaoAuthenticationProvider.additionalAuthenticationChecks()` 内部，开发者零代码 |
| Session 是谁创建的？ | **Tomcat**（`request.getSession()`），不是 Spring Security |
| Cookie 是什么时候返回的？ | 第一次创建 Session 的 HTTP 响应中，Tomcat 自动添加 `Set-Cookie` |
| SecurityContext 为什么能保存当前用户？ | `ThreadLocal`（同请求共享）+ `HttpSession`（跨请求持久化）双层存储 |
| Principal 是如何生成的？ | `DaoAuthenticationProvider.createSuccessAuthentication()` 把 `CustomUserDetails` 设为 principal |

---

## 13. 深度问答：学习过程中的关键疑问

> 以下是在学习本项目过程中提出的真实问题及逐层深入的解答，按照学习认知的自然顺序排列。

### 13.1 既然两边逻辑一样，为什么选 Spring Security？原版代码量更少啊

**代码量少，不等于功能少。** 把两边的代码放到一起比：

```
功能                      Session版（你写的）              Security版（框架给的）
─────────────────────────────────────────────────────────────────────────────
登录验证                   手写 login() 方法               UsernamePasswordAuthenticationFilter
密码加密验证               手写 BCrypt.matches()            DaoAuthenticationProvider 自动调用
Session 管理               手写 setAttribute/getAttribute  SecurityContextHolderFilter 自动管理
未登录拦截                 手写 Interceptor                 AuthorizationFilter
权限控制（RBAC）           完全没有！所有用户一视同仁        .hasRole("ADMIN") 一行解决
403 区分"没登录"/"没权限"   没有，统一跳 /login              ExceptionTranslationFilter 自动区分
CSRF 防护                  没有                             CsrfFilter 默认开启
Session 固定攻击防护        没有                             自动换 Session ID
退出登录                   手写 session.invalidate()        LogoutFilter 自动清理 SecurityContext
密码存储后清除              手写？没有                      认证后自动清除 credentials
```

Session 版"看起来"代码少，是因为它**缺了很多安全功能**。当需求从 Demo 变成真实产品时，Session 版需要全部重写，而 Security 版只需一行配置。

### 13.2 认证通过后立刻清除密码——Session 泄露怎么办？

**密码是"证明身份"的凭证，证明完就该销毁。JSESSIONID 是"维持身份"的凭证，它的泄露风险靠超时、HTTPS、HttpOnly 等机制来降低。这是两个不同层次的防护。**

```
认证前：UsernamePasswordAuthenticationToken("demo", "password123")
        → 密码在内存里，整个请求链的任何代码都可能读到

认证后：UsernamePasswordAuthenticationToken(customUserDetails, null, [ROLE_ADMIN])
        → 密码清空！后续代码即使打印 getCredentials() 也只能拿到 null
```

不清空密码的风险：任何日志打印 `authentication.getCredentials()` 都会泄露明文密码；任何序列化 Authentication 对象的代码都会把密码传播出去。

Session 泄露确实会被攻击者取代身份，但攻击者拿不到明文密码（密码早在登录那一刻就被清除了）。这是纵深防御——每一层都降低攻击面。

### 13.3 普通开发者能拿到密码吗？

**登录那一瞬间能，之后不能。** 时间窗口非常短——只有从 `UsernamePasswordAuthenticationFilter` 提取表单数据，到 `DaoAuthenticationProvider` 验证完毕这短短几毫秒内，`credentials` 字段才存着明文密码。验证通过后立刻被 `null` 替换。

Spring Security 故意这样设计——把这个风险窗口缩到最小，而且只有在 `POST /login` 这一个请求中才存在这个窗口，其他任何请求（如 `GET /home`）拿到的 `getCredentials()` 永远是 `null`。

### 13.4 CustomUserDetailsService 和 BCryptPasswordEncoder 是类还是函数？

它们都是**类**，但出现在不同的位置时有不同的含义：

```java
// 这一行是"声明变量"（字段声明），不是函数：
@Autowired
private CustomUserDetailsService customUserDetailsService;
//     ↑ 类型（你写的类）              ↑ 变量名

// 这一行是"方法（函数）"：
@Bean
public BCryptPasswordEncoder passwordEncoder() {
//     ↑ 返回类型（Spring Security 自带的类）  ↑ 方法名
    return new BCryptPasswordEncoder();
}
```

区分来源：
- `org.springframework.security.xxx` 开头的 → jar 包里自带的类
- `com.demo.security.xxx` 开头的 → 你自己写的类

### 13.5 SecurityConfig 里全是注释，代码逻辑在哪里？

**SecurityConfig 不是写逻辑的地方，它是"接线板"——把你写的零件和 Spring Security 自带的零件连接起来。**

```java
.formLogin(form -> form
    .loginPage("/login")          // 声明：用我的 login.html
    .loginProcessingUrl("/login") // 声明：拦截 POST /login
)
```

这行配置背后，Spring Security 在 jar 包里执行了几百行代码：创建 `UsernamePasswordAuthenticationFilter` → 设置拦截 URL → 配置成功/失败处理器 → 插入 Filter 链。

**你实际写过逻辑的代码**（真正需要实现的）只有：
- `CustomUserDetailsService.loadUserByUsername()` → 告诉框架"去哪个数据库查用户"
- `CustomUserDetails.getAuthorities()` → 告诉框架"这个用户有什么角色"
- `UserService.register()` → 注册业务逻辑

其余全是 jar 包里的代码，你只是在"配置"而非"实现"。

### 13.6 每个请求都要经过全部 13 个 Filter 吗？

**是经过全部 13 个，但不是每个都"干活"。** 每个 Filter 内部有自己的判断逻辑：

| Filter | 什么情况下干活 | 什么情况下跳过 |
|--------|--------------|--------------|
| CsrfFilter | POST/PUT/DELETE 请求 | GET/HEAD 请求 |
| UsernamePasswordAuthFilter | `POST /login` | 其他所有 URL |
| LogoutFilter | `/logout` | 其他 URL |
| AuthorizationFilter | 不在 `permitAll()` 白名单的路径 | `/login`、`/register` 等 |

Filter 代码在 jar 包里（`spring-security-web-6.3.0.jar`），你的 `SecurityConfig` 只是"配置"它们的行为。`http.build()` 那一刻，所有配置被编译进对应的 Filter 对象。

### 13.7 SecurityContext 为什么要放到 ThreadLocal 里？

**让"当前用户是谁"这个信息，对当前线程里的任何代码都立即可用，不需要层层传参。**

```java
// 用 ThreadLocal（Security 版）——任何地方直接拿
@Service
public class UserService {
    public void doSomething() {
        // Service 层直接拿，不需要 Controller 传下来！
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        log.info("用户 {} 执行了某操作", auth.getName());
    }
}

// 不用 ThreadLocal（Session 版）——必须层层传参
@Service
public class UserService {
    public void doSomething(UserSessionInfo user) {  // ← 每个方法都要多一个参数！
        log.info("用户 {} 执行了某操作", user.getUsername());
    }
}
```

ThreadLocal 的本质：`ThreadLocal` 是 JDK 自带的类（`java.lang.ThreadLocal`），每个线程内部有一个 `threadLocals` Map，只能当前线程自己访问。Tomcat 一个线程同时只处理一个请求，天然隔离了不同用户。

### 13.8 请求体是什么？请求头和请求体是怎么分的？

一个 HTTP 请求就像一封信：

```
┌─────────────────────────────────────────────┐
│  请求行：POST /login HTTP/1.1          ← 方法 + 路径 + 协议   │
├─────────────────────────────────────────────┤
│  请求头（信封标签）：                          │
│  Host: localhost:8082                       │
│  Cookie: JSESSIONID=83911F77...             │
│  Content-Type: application/x-www-form-urlencoded   │
│  Content-Length: 49                         │
├─────────────────────────────────────────────┤
│                                             │
│  ┌───────────────┐                          │
│  │ 空行（CRLF）   │  ← 必须！分隔头部和 Body    │
│  └───────────────┘                          │
│                                             │
│  请求体（信封里的信纸）：                       │
│  username=demo&password=password123&_csrf=abc123  │
└─────────────────────────────────────────────┘
```

**GET 请求没有 Body**——这是 HTTP 协议的约定，GET 是"去拿东西"，参数拼在 URL 上。POST 是"去提交东西"，数据放在 Body 里。

关于抓包能看到密码：**Spring Security 不负责传输加密。** 加密是 HTTPS（TLS）的事。HTTP 明文传输下，Wireshark 一抓就能看到密码。这就是为什么生产环境必须用 HTTPS。

### 13.9 开了 HttpOnly; Secure; SameSite=Lax，就能完全防 CSRF 吗？

**不能。** 三个原因：

**原因一**：SameSite=Lax 不防 GET 请求的 CSRF——从攻击者页面点的 `<a>` 链接，GET 请求仍然带 Cookie。所以所有修改操作必须用 POST。

**原因二**：老浏览器（IE11 等）完全不支持 SameSite——这些用户的浏览器上 SameSite 形同虚设，必须靠 CSRF Token 兜底。

**原因三**：同站 XSS 可以绕过一切——如果攻击者在你的网站上注入了 JS，这段代码运行在你的域名下，不是"跨站"，SameSite 不拦截；而且攻击者可以发 fetch 读取页面上的 CSRF Token，Token 也被绕过。

**正确的 CSRF 防护是三层防线叠加**：SameSite（浏览器层面）+ CSRF Token（服务端层面）+ 消除 XSS 漏洞（应用层面）。缺少任何一层，剩下两层的防护压力就倍增。

### 13.10 内存泄漏的后果只有数据泄露吗？

**不止。** 内存泄漏本身是"内存被占着不放"，但在 ThreadLocal 场景下，后果更严重：

| 后果 | 说明 |
|------|------|
| 内存耗尽 | 200 个线程的 ThreadLocal 都没清 → GC 回收不了 → OOM → 服务崩溃 |
| 数据串扰 | 线程归还池后复用时，ThreadLocal 里还是上一个用户的 SecurityContext → 用户B 以用户A 的身份操作！ |
| GC 效率下降 | 有泄漏的对象不敢回收但又要不断扫描 → Full GC 越来越频繁 → 服务响应越来越慢 |

Spring Security 在每个请求结束时用 `finally` 块保证一定调用 `SecurityContextHolder.clearContext()`。这是防止数据串扰的关键设计。

### 13.11 @Configuration、@EnableWebSecurity、@Bean 各起到什么作用？

Spring 不是"魔法"，它需要标记才知道哪些类要处理：

```java
@Configuration          // ← "我是一个配置类，Spring 请扫描我！"
@EnableWebSecurity      // ← "启用 Web 安全，导入 Filter 链等自动配置"
public class SecurityConfig {

    @Bean               // ← "执行这个方法，把返回值放到容器里管理"
    public BCryptPasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
        // 效果：全局只有一个 BCryptPasswordEncoder 实例，
        // 任何 @Autowired 注入的都是同一个对象
    }
}
```

**没有这些注解** → Spring 扫描时跳过这个类 → 什么都没发生 → 你的 `SecurityConfig` 就是一个普通的 Java 类。

`@EnableWebSecurity` 背后触发了：导入 `WebSecurityConfiguration`（创建 FilterChainProxy）、导入 `HttpSecurityConfiguration`（创建 Builder）、启用 `@PreAuthorize` 等注解支持、激活默认安全配置。

### 13.12 Controller 和 Filter 是什么关系？

**Filter 在 Controller 之前执行，Controller 根本不知道 Filter 的存在。**

```
HTTP 请求进来
    │
    ▼
┌─────────────────────────────┐
│     Filter 层（13个）         │  ← Spring Security（jar 包里的代码）
│  所有安全检查在这里完成        │     你一行都没写
└─────────────────────────────┘
    │  全部通过后
    ▼
┌─────────────────────────────┐
│   DispatcherServlet         │  ← Spring MVC 分发器
└─────────────────────────────┘
    │  根据 URL 分发给对应 Controller
    ▼
┌─────────────────────────────┐
│   你的 Controller            │  ← 你的代码
│   AuthController            │     只负责返回页面、展示数据
│   HomeController            │     不关心安全！
└─────────────────────────────┘
```

这就是为什么 Controller 里完全没有安全检查代码——安全在 Filter 层已经全部做完了。Controller 拿到 `Authentication` 参数时，Spring MVC 已经把已认证的 Token 注入进来了。

### 13.13 `SPRING_SECURITY_CONTEXT` 这个默认 Key 被攻击者知道了能利用吗？

**不能。** 它只是服务器内存中 HashMap 的一个键名，浏览器永远看不到。攻击者需要的是**能修改服务器内存的能力**（比如远程代码执行漏洞），而不是知道键名。

这个 Key 就像你家门锁的品牌名——知道品牌不等于能开锁。它的安全性不依赖于"保密"，而是依赖于它只存在于服务器内存中这个事实。

> 类比的例子：Session 版用的 Key 是 `"SESSION_USER"`，Security 版用的 Key 是 `"SPRING_SECURITY_CONTEXT"`。两者的安全级别完全一样——攻击者既看不到也改不了服务器内存里的东西。

### 13.14 ThreadLocal 只活在 Tomcat 里吗？它的生命周期是什么？

**ThreadLocal 是 JDK 自带的类（`java.lang.ThreadLocal`），和 Tomcat 无关。** 但它的生命周期和 Tomcat 的线程模型紧密配合：

```
一个线程的生命周期：

① 线程创建（Tomcat 启动时）
   └─ threadLocals Map 是空的

② 接到请求
   └─ SecurityContextHolderFilter 把 SecurityContext 放进去
      threadLocals: {contextHolder → SecurityContext{demo, ROLE_ADMIN}}

③ 请求处理中
   └─ Controller、Service、Repository 任意位置都能 get() 到

④ 请求结束
   └─ SecurityContextHolderFilter 调用 ThreadLocal.remove()
      threadLocals: {} ← 清空！归还给线程池的线程是"干净的"

⑤ 线程复用于下一个请求
   └─ 重新从 ② 开始

⑥ Tomcat 关闭
   └─ 线程销毁，threadLocals 整个被 GC 回收
```

**一句话总结**：ThreadLocal 让"当前请求的用户是谁"在整个处理链中随时可查，同时把不同请求的用户完全隔离开。它的生命周期 = 一个 HTTP 请求的长度。

---

## 🎯 学习路线总结

```
第1步：理解 Maven 和 Spring 的角色分工
        ↓
第2步：理解项目结构（src/target/pom.xml）
        ↓
第3步：理解 SecurityFilterChain = 13 个 Filter 排成的安检通道
        ↓
第4步：跟踪一个"未登录访问"的完整链路
        ↓
第5步：跟踪一个"登录认证"的 9 步流程
       （这是最核心的部分！理解每一层调用关系）
        ↓
第6步：理解 SecurityContext 的双层存储机制
       （ThreadLocal + HttpSession）
        ↓
第7步：理解认证 ≠ 授权，
       了解角色权限控制（hasRole/hasAnyRole）
        ↓
第8步：理解 CSRF、Cookie 安全属性、
       Spring Security 的默认保护机制
        ↓
第9步：对比手写 Session 版，理解框架"替你做掉了什么"
        ↓
第10步：审视安全漏洞，理解"框架不能替你做什么"
```

> **最重要的心得**：Spring Security 不是魔法。它的每一个 Filter、每一个 Provider，背后都是你手写版中对应的那几行代码。学 Spring Security 的本质，就是理解"框架把我的代码搬到了哪里，又是如何自动编排它们的"。

---

*本文基于 Spring Boot 3.3.0 + Spring Security 6.3.0 + Java 17 编写。完整项目源码见配套 Demo。*
