class App {
  void run(String cmd) throws Exception {
    Runtime.getRuntime().exec(cmd);
  }

  String lookup(javax.servlet.http.HttpServletRequest request) {
    return request.getParameter("name");
  }
}
