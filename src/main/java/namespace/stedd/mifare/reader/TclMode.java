package namespace.stedd.mifare.reader;

import namespace.stedd.data.type.ExoNumber;

import java.util.ArrayList;
import java.util.List;

/**
 * Управление параметрами опций режима T=CL.
 * @author Namespace Stedd
 */
public class TclMode {

    /**
     * Параметр опций.
     */
    private final byte[] option;

    /**
     * Создание управления параметрами опций режима T=CL.
     * @author Namespace Stedd
     * @param option параметр опций
     */
    public TclMode(byte[] option) {
        this.option = option;
    }

    /**
     * Создание управления параметрами опций режима T=CL.
     * @author Namespace Stedd
     * @param option параметр опций
     */
    public TclMode(short option) {
        this.option = ExoNumber.toByteArray(option);
    }

    /**
     * Получение параметра опций.
     * @author Namespace Stedd
     * @return параметр опций
     */
    public byte[] getOption() {
        return this.option;
    }

    /**
     * Создание Конструктора параметра опций для первого шага комбинирования.
     * @author Namespace Stedd
     * @return Конструктор параметра опций для первого шага комбинирования
     */
    public static StartStepBuilder newBuilder() {
        return new StartStepBuilder();
    }

    /**
     * Конструктор параметра опций для первого шага комбинирования.
     * @author Namespace Stedd
     */
    public static class StartStepBuilder {

        /**
         * Создание Конструктора параметра опций для первого шага комбинирования.
         * @author Namespace Stedd
         */
        public StartStepBuilder() {

        }

        /**
         * Добавление первого параметра.
         * @author Namespace Stedd
         * @param comboParameter выбранный первый параметр
         * @return Конструктор параметра опций для второго шага комбинирования
         */
        public MiddleStepBuilder add(FirstComboParameter comboParameter) {
            return new MiddleStepBuilder(comboParameter.value);
        }

    }

    /**
     * Конструктор параметра опций для второго шага комбинирования.
     * @author Namespace Stedd
     */
    public static class MiddleStepBuilder {

        /**
         * Первый параметр.
         */
        private short option;

        /**
         * Создание Конструктора параметра опций для второго шага комбинирования.
         * @param option первый параметр
         * @author Namespace Stedd
         */
        public MiddleStepBuilder(short option) {
            this.option = option;
        }

        /**
         * Добавление второго параметра.
         * @author Namespace Stedd
         * @param comboParameters выбранные вторые параметры
         * @return Конструктор параметра опций для третьего шага комбинирования
         */
        public FinalStepBuilder add(SecondComboParameter... comboParameters) {
            List<SecondComboParameter> used = new ArrayList<>();
            for (SecondComboParameter comboParameter : comboParameters) {
                if (!used.contains(comboParameter)) {
                    this.option += comboParameter.value;
                    used.add(comboParameter);
                }
            }
            return new FinalStepBuilder(this.option);
        }

    }

    /**
     * Конструктор параметра опций для третьего шага комбинирования.
     * @author Namespace Stedd
     */
    public static class FinalStepBuilder {

        /**
         * Сумма первых двух параметров.
         */
        private short option;

        /**
         * Создание Конструктора параметра опций для третьего шага комбинирования.
         * @author Namespace Stedd
         * @param option сумма первых двух параметров
         */
        public FinalStepBuilder(short option) {
            this.option = option;
        }

        /**
         * Добавление третьего параметра.
         * @author Namespace Stedd
         * @param comboParameters выбранные третьи параметры
         * @return управление параметрами опций режима T=CL
         */
        public TclMode add(ThirdComboParameter... comboParameters) {
            List<ThirdComboParameter> used = new ArrayList<>();
            for (ThirdComboParameter comboParameter : comboParameters) {
                if (!used.contains(comboParameter)) {
                    this.option += comboParameter.value;
                    used.add(comboParameter);
                }
            }
            return new TclMode(this.option);
        }

    }

    /**
     * Перечисление первых параметров комбинации.
     */
    public enum FirstComboParameter {

        /**
         * #define PH_EXCHANGE_DEFAULT 0x0000U
         * <br><br>
         * Режим обмена по умолчанию.
         * <br><br>
         * Для выполнения буферизации комбинируйте с PH_EXCHANGE_BUFFERED_BIT
         * и PH_EXCHANGE_LEAVE_BUFFER_BIT
         * <br><br>
         * Специфично для ISO14443-4:
         * Выполняет цепочную передачу Tx/Rx с картой.
         * <br><br>
         * Возвращает PH_ERR_SUCCESS_CHAINING, если RxBuffer полон и не
         * отправляет подтверждение (ACK) для последнего принятого блока.
         */
        PH_EXCHANGE_DEFAULT((short) 0x0000),

        /**
         * #define PH_EXCHANGE_TXCHAINING 0x0001U
         * <br><br>
         * Специфично для ISO14443-4:
         * Передает данные в карту цепочной передачей.
         * <br><br>
         * Комбинируется с PH_EXCHANGE_BUFFERED_BIT и
         * PH_EXCHANGE_LEAVE_BUFFER_BIT для выполнения буферизации.
         * <br><br>
         * Не принимает никаких данных.
         */
        PH_EXCHANGE_TXCHAINING((short) 0x0001),

        /**
         * #define PH_EXCHANGE_RXCHAINING 0x0002U
         * <br><br>
         * Специфично для ISO14443-4:
         * Начинает передачу с блоком R(ACK) и выполняет цепочную передачу Rx с
         * картой.
         * <br><br>
         * Возвращает PH_ERR_SUCCESS_CHAINING, если RxBuffer полон и не
         * подтверждает (ACK) последний принятый блок.
         */
        PH_EXCHANGE_RXCHAINING((short) 0x0002),

        /**
         * #define PH_EXCHANGE_RXCHAINING_BUFSIZE 0x0003U
         * <br><br>
         * Специфично для ISO14443-4:
         * Начинает передачу с блоком R(ACK) и выполняет цепочную передачу Rx с
         * картой.
         * <br><br>
         * Завершает цепочную передачу Rx с картой, если RxBuffer полон.
         */
        PH_EXCHANGE_RXCHAINING_BUFSIZE((short) 0x0003),

        ;

        /**
         * Значение параметра.
         */
        private final short value;

        /**
         * Создание первого параметра комбинации.
         * @author Namespace Stedd
         * @param value значение параметра
         */
        FirstComboParameter(short value) {
            this.value = value;
        }

        /**
         * Получение значения параметра.
         * @author Namespace Stedd
         * @return значение параметра
         */
        public short getValue() {
            return this.value;
        }

    }

    /**
     * Перечисление вторых параметров комбинации.
     */
    public enum SecondComboParameter {

        /**
         * #define PH_EXCHANGE_TX_CRC 0x0010U
         * <br><br>
         * Добавлять TX CRC.
         */
        PH_EXCHANGE_TX_CRC((short) 0x0010),

        /**
         * #define PH_EXCHANGE_RX_CRC 0x0020U
         * <br><br>
         * Добавлять RX CRC.
         */
        PH_EXCHANGE_RX_CRC((short) 0x0020),

        /**
         * #define PH_EXCHANGE_PARITY 0x0040U
         * <br><br>
         * Добавлять признак четности.
         */
        PH_EXCHANGE_PARITY((short) 0x0040),

        ;

        /**
         * Значение параметра.
         */
        private final short value;

        /**
         * Создание второго параметра комбинации.
         * @author Namespace Stedd
         * @param value значение параметра
         */
        SecondComboParameter(short value) {
            this.value = value;
        }

        /**
         * Получение значения параметра.
         * @author Namespace Stedd
         * @return значение параметра
         */
        public short getValue() {
            return this.value;
        }

    }

    /**
     * Перечисление третьих параметров комбинации.
     */
    public enum ThirdComboParameter {

        /**
         * #define PH_EXCHANGE_LEAVE_BUFFER_BIT 0x4000U
         * <br><br>
         * Не производит очистки внутреннего буфера перед выполнением операции.
         * <br><br>
         * Если этот бит установлен и данные переданы, то содержимое внутреннего буфера
         * отправляются в первую очередь.
         */
        PH_EXCHANGE_LEAVE_BUFFER_BIT((short) 0x4000),

        /**
         * #define PH_EXCHANGE_BUFFERED_BIT 0x8000U
         * <br><br>
         * Буферизует Tx-Data во внутренний буфер вместо его передачи.
         */
        PH_EXCHANGE_BUFFERED_BIT((short) 0x8000),

        ;

        /**
         * Значение параметра.
         */
        private final short value;

        /**
         * Создание третьего параметра комбинации.
         * @author Namespace Stedd
         * @param value значение параметра
         */
        ThirdComboParameter(short value) {
            this.value = value;
        }

        /**
         * Получение значения параметра.
         * @author Namespace Stedd
         * @return значение параметра
         */
        public short getValue() {
            return this.value;
        }

    }

}
