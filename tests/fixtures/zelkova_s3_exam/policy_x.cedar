// Policy X (Zelkova Fig. 2a): students may read the exam;
// TAs may read both the exam and the answers.
permit(principal == User::"students", action == Action::"getObject", resource)
when { resource.key == "cs240/Exam.pdf" };

permit(principal == User::"tas", action == Action::"getObject", resource)
when {
  resource.key == "cs240/Exam.pdf" || resource.key == "cs240/Answer.pdf"
};
