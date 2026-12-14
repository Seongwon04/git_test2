using System;

namespace TODO_TEST
{
    /// <summary>
    /// 사칙연산 계산기
    /// </summary>
    public class Calculator
    {
        /// <summary>
        /// dividend를 divisor로 나눈 값을 반환합니다.
        /// </summary>
        /// <exception cref="DivideByZeroException">divisor가 0인 경우</exception>
        public double Divide(double dividend, double divisor)
        {
            if (divisor == 0)
            {
                throw new DivideByZeroException("0으로 나눌 수 없습니다.");
            }

            return dividend / divisor;
        }
    }
}
